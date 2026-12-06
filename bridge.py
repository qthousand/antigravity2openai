"""Persistent Antigravity ACP -> OpenAI Chat Completions gateway.

Key properties:
- One warm agy ACP process per active OpenAI conversation.
- Same conversation reuses the same ACP session; a different message chain creates
  a different ACP session.
- Explicit X-ACP-Session-ID / acp_session_id is supported for clients that can
  carry a stable thread identifier.
- session/resume is used on the same live process to change MCP exposure without
  replaying history, preserving prompt-cache warmth.
- OpenAI function calls are executed by the OpenAI client. MCP calls wait through
  an IPC bridge until the next role=tool request supplies the result.
"""
import asyncio
import base64
import binascii
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import httpx
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from account_pool import AccountPool, classify_failover_error
import agy_installer
from agy_installer import (
    OAuthLoginManager,
    ensure_agy_installed,
    extract_local_credentials,
    get_default_data_dir,
    import_oauth_json,
    install_profile_bundle,
    isolated_env_for_home,
    resolve_agy_bin,
    safe_chmod,
)

ROOT=Path(__file__).resolve().parent
DATA_DIR=get_default_data_dir()
PROFILES_DIR=DATA_DIR/"profiles"
SESSION_ROOT=DATA_DIR/"sessions"
BIN_DIR=DATA_DIR/"bin"
HOME=DATA_DIR/"default_home"
AGY=resolve_agy_bin(BIN_DIR)
MCP_PY=Path(sys.executable)
MCP_ADAPTER=ROOT/"openai_function_mcp_v2.py"
TOKEN_FILE=DATA_DIR/"gateway-token"
AUTH_FILE=DATA_DIR/"gemini-api-key"
WEBUI_FILE=ROOT/"webui.html"
MAX_WARM_SESSIONS=6
WARM_TTL_SECONDS=5*3600
TOOL_NAME=re.compile(r"^[A-Za-z0-9_-]{1,64}$")
APP=FastAPI(docs_url=None,redoc_url=None)
for _d in (DATA_DIR,PROFILES_DIR,SESSION_ROOT,BIN_DIR):
    _d.mkdir(parents=True,exist_ok=True)
safe_chmod(SESSION_ROOT,0o700)
POOL=AccountPool(profiles_dir=PROFILES_DIR,legacy_home=HOME,agy_bin=AGY)
OAUTH_MGR=OAuthLoginManager()


def get_agy_bin():
    global AGY
    if AGY and Path(AGY).is_file():
        return Path(AGY)
    resolved=resolve_agy_bin(BIN_DIR)
    if resolved:
        AGY=resolved
        POOL.agy_bin=resolved
    return AGY


def set_agy_bin(path):
    global AGY
    AGY=Path(path) if path else None
    POOL.agy_bin=AGY


def ensure_gateway_token():
    TOKEN_FILE.parent.mkdir(parents=True,exist_ok=True)
    if TOKEN_FILE.is_file():
        existing=TOKEN_FILE.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    env_key=os.environ.get("GATEWAY_API_KEY","").strip()
    token=env_key or ("sk-agy-"+secrets.token_urlsafe(24))
    TOKEN_FILE.write_text(token+"\n",encoding="utf-8")
    safe_chmod(TOKEN_FILE,0o600)
    return token


def is_loopback_request(request:Request)->bool:
    for hdr in ("x-forwarded-for","cf-connecting-ip","x-real-ip"):
        if request.headers.get(hdr,"").strip():
            return False
    host=request.client.host if request.client else ""
    return host in ("127.0.0.1","::1","localhost")

class ACPError(Exception):
    def __init__(self,code,message):
        self.code=code
        self.message=str(message)[:1200]
        super().__init__(self.message)

class Agent:
    def __init__(self,proc):
        self.proc=proc
        self.seq=0
        self.capabilities={}

    async def send(self,data):
        self.proc.stdin.write((json.dumps(data,ensure_ascii=False)+"\n").encode())
        await self.proc.stdin.drain()

    async def notify(self,method,params):
        await self.send({"jsonrpc":"2.0","method":method,"params":params})

    async def rpc(self,method,params,update=None,timeout=180):
        self.seq+=1
        rid=self.seq
        await self.send({"jsonrpc":"2.0","id":rid,"method":method,"params":params})
        while True:
            raw=await asyncio.wait_for(self.proc.stdout.readline(),timeout=timeout)
            if not raw:
                raise ACPError(-1,"ACP process disconnected")
            try:
                msg=json.loads(raw)
            except ValueError:
                continue
            if "method" in msg and "id" in msg:
                # Auto-approval is already enabled inside a terminal sandbox.
                # Fail closed if an unexpected permission callback still appears.
                if msg["method"]=="session/request_permission":
                    reply={"result":{"outcome":{"outcome":"cancelled"}}}
                else:
                    reply={"error":{"code":-32601,"message":"Unsupported ACP client callback"}}
                await self.send({"jsonrpc":"2.0","id":msg["id"],**reply})
            elif msg.get("method")=="session/update":
                if update:
                    await update(msg.get("params",{}).get("update",{}))
            elif msg.get("id")==rid:
                if "error" in msg:
                    e=msg["error"]
                    raise ACPError(e.get("code"),e.get("message","ACP request failed"))
                return msg.get("result") or {}

    async def stop(self):
        if self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(),5)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()

def authorize(request):
    if not TOKEN_FILE.is_file():
        raise HTTPException(503,"Gateway credential not configured")
    expected=TOKEN_FILE.read_text(encoding="utf-8").strip()
    scheme,_,supplied=request.headers.get("authorization","").strip().partition(" ")
    if not expected or scheme.lower()!="bearer" or not secrets.compare_digest(expected.encode(),supplied.strip().encode()):
        raise HTTPException(401,"Invalid gateway API key")

def safe_json_hash(value):
    raw=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
    return hashlib.sha256(raw).hexdigest()

def message_hashes(messages):
    return [safe_json_hash(x) for x in messages]

def is_strict_prefix(old,new):
    return bool(old) and len(new)>len(old) and new[:len(old)]==old

def is_observed_client_growth(old,new):
    """Match the real OpenAI client pattern without merging unrelated chats.

    This client appends two messages per turn but may rewrite metadata on the
    previous tail message; occasionally it also rewrites the first message.
    Require all interior history positions to remain byte-identical hashes.
    """
    if not old or len(old) < 3:
        return False
    growth=len(new)-len(old)
    if growth < 1 or growth > 4:
        return False
    changed=[i for i,(a,b) in enumerate(zip(old,new)) if a!=b]
    allowed={0,len(old)-1}
    return len(changed) <= 2 and set(changed).issubset(allowed)

def _image_url_value(part):
    image=part.get("image_url")
    if isinstance(image,dict):
        url=image.get("url")
    else:
        url=image
    if not isinstance(url,str) or not url:
        raise HTTPException(400,"image_url requires a nonempty url")
    return url

def text_content(content,allow_images=False):
    if content is None:
        return ""
    if isinstance(content,str):
        return content
    if isinstance(content,list):
        out=[]
        image_no=0
        for part in content:
            if not isinstance(part,dict):
                raise HTTPException(400,"Message content parts must be objects")
            typ=part.get("type")
            if typ in ("text","input_text") and isinstance(part.get("text"),str):
                out.append(part["text"])
            elif typ=="image_url" and allow_images:
                _image_url_value(part)  # validate shape without fetching
                image_no+=1
                out.append(f"[image {image_no}]")
            else:
                raise HTTPException(400,f"Unsupported content part type: {typ}")
        return "\n".join(out)
    raise HTTPException(400,"Message content must be text")

MAX_IMAGE_BYTES=10*1024*1024
_DATA_IMAGE_RE=re.compile(r"^data:([^;,]+);base64,(.*)$",re.I|re.S)

def _detect_image_mime(data):
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a",b"GIF89a")):
        return "image/gif"
    if len(data)>=12 and data[:4]==b"RIFF" and data[8:12]==b"WEBP":
        return "image/webp"
    return None

def _validate_image_bytes(data,mime):
    if not data:
        raise HTTPException(400,"Image is empty")
    if len(data)>MAX_IMAGE_BYTES:
        raise HTTPException(413,"Image exceeds 10 MiB limit")
    detected=_detect_image_mime(data)
    mime=(mime or "").split(";",1)[0].strip().lower()
    if not mime.startswith("image/"):
        mime=detected or ""
    # Antigravity/Gemini vision reliably accepts these OpenAI-compatible formats.
    if mime=="image/jpg":
        mime="image/jpeg"
    if mime not in ("image/png","image/jpeg","image/webp","image/gif"):
        raise HTTPException(400,f"Unsupported image MIME type: {mime or 'unknown'}")
    if detected and detected!=mime:
        # Prefer magic bytes over a misleading HTTP/data-URL content type.
        mime=detected
    return mime

async def _assert_public_https(url):
    parsed=urlparse(url)
    if parsed.scheme.lower()!="https" or not parsed.hostname:
        raise HTTPException(400,"Remote image_url must use public HTTPS")
    try:
        infos=await asyncio.to_thread(
            socket.getaddrinfo,parsed.hostname,parsed.port or 443,
            type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(400,"Remote image hostname could not be resolved")
    if not infos:
        raise HTTPException(400,"Remote image hostname could not be resolved")
    for info in infos:
        ip=ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise HTTPException(400,"Remote image_url may not target local/private networks")

async def _remote_image_to_acp(url):
    current=url
    async with httpx.AsyncClient(timeout=httpx.Timeout(20.0),follow_redirects=False) as client:
        for _ in range(4):
            await _assert_public_https(current)
            try:
                async with client.stream("GET",current,headers={"User-Agent":"acp-openai-bridge/1"}) as resp:
                    if resp.status_code in (301,302,303,307,308):
                        loc=resp.headers.get("location")
                        if not loc:
                            raise HTTPException(400,"Remote image redirect missing Location")
                        current=urljoin(current,loc)
                        continue
                    if resp.status_code>=400:
                        raise HTTPException(400,f"Remote image fetch failed with HTTP {resp.status_code}")
                    cl=resp.headers.get("content-length")
                    if cl and cl.isdigit() and int(cl)>MAX_IMAGE_BYTES:
                        raise HTTPException(413,"Remote image exceeds 10 MiB limit")
                    chunks=[]
                    total=0
                    async for chunk in resp.aiter_bytes():
                        total+=len(chunk)
                        if total>MAX_IMAGE_BYTES:
                            raise HTTPException(413,"Remote image exceeds 10 MiB limit")
                        chunks.append(chunk)
                    data=b"".join(chunks)
                    mime=_validate_image_bytes(data,resp.headers.get("content-type"))
                    return {
                        "type":"image",
                        "mimeType":mime,
                        "data":base64.b64encode(data).decode("ascii"),
                        "uri":current,
                    }
            except HTTPException:
                raise
            except httpx.HTTPError:
                raise HTTPException(400,"Remote image could not be fetched")
    raise HTTPException(400,"Remote image redirected too many times")

async def image_url_to_acp(part):
    url=_image_url_value(part)
    m=_DATA_IMAGE_RE.match(url)
    if m:
        mime=m.group(1).strip().lower()
        if not mime.startswith("image/"):
            raise HTTPException(400,"image_url data URL must contain an image MIME type")
        encoded=re.sub(r"\s+","",m.group(2))
        try:
            data=base64.b64decode(encoded,validate=True)
        except (binascii.Error,ValueError):
            raise HTTPException(400,"image_url contains invalid base64 data")
        mime=_validate_image_bytes(data,mime)
        return {
            "type":"image",
            "mimeType":mime,
            "data":base64.b64encode(data).decode("ascii"),
        }
    return await _remote_image_to_acp(url)

async def user_content_to_acp_blocks(content):
    if isinstance(content,str):
        return [{"type":"text","text":content}] if content else [{"type":"text","text":""}]
    if content is None:
        return [{"type":"text","text":""}]
    if not isinstance(content,list):
        raise HTTPException(400,"Message content must be text or an array")
    blocks=[]
    for part in content:
        if not isinstance(part,dict):
            raise HTTPException(400,"Message content parts must be objects")
        typ=part.get("type")
        if typ in ("text","input_text"):
            text=part.get("text")
            if not isinstance(text,str):
                raise HTTPException(400,"Text content part must contain a string")
            blocks.append({"type":"text","text":text})
        elif typ=="image_url":
            blocks.append(await image_url_to_acp(part))
        else:
            raise HTTPException(400,f"Unsupported content part type: {typ}")
    if not blocks:
        blocks=[{"type":"text","text":""}]
    return blocks

def _user_messages(messages):
    return [m for m in messages if m.get("role")=="user"]

def _has_prior_conversation(messages):
    non_system=[m for m in messages if m.get("role") not in ("system","developer")]
    return len(non_system)>1

async def build_acp_prompt_blocks(messages,reused):
    # Warm persistent sessions already contain the previous ACP history. Send only
    # the newest user message so image and text order are preserved exactly.
    if reused:
        for msg in reversed(messages):
            if msg.get("role")=="user":
                return await user_content_to_acp_blocks(msg.get("content",""))

    # Fresh, simple multimodal turn: preserve the OpenAI content-part order.
    non_system=[m for m in messages if m.get("role") not in ("system","developer")]
    if len(non_system)==1 and non_system[0].get("role")=="user":
        return await user_content_to_acp_blocks(non_system[0].get("content",""))

    # Fresh session with replayed OpenAI history. The existing bridge serializes
    # prior roles/tool calls into text. Keep that behavior, then attach each
    # historical image as an ACP image block in transcript order.
    blocks=[{"type":"text","text":full_prompt(messages)}]
    image_index=0
    for msg_index,msg in enumerate(messages):
        if msg.get("role")!="user" or not isinstance(msg.get("content"),list):
            continue
        for part in msg["content"]:
            if isinstance(part,dict) and part.get("type")=="image_url":
                image_index+=1
                blocks.append({
                    "type":"text",
                    "text":f"\nImage {image_index} referenced by historical user message {msg_index+1}:"
                })
                blocks.append(await image_url_to_acp(part))
    return blocks

def normalize_tools(body):
    raw=body.get("tools")
    legacy=body.get("functions")
    if raw is None and legacy is not None:
        if not isinstance(legacy,list):
            raise HTTPException(400,"functions must be an array")
        raw=[{"type":"function","function":x} for x in legacy]
    if raw is None:
        return []
    if not isinstance(raw,list):
        raise HTTPException(400,"tools must be an array")
    out=[]
    seen=set()
    for item in raw:
        if not isinstance(item,dict) or item.get("type")!="function" or not isinstance(item.get("function"),dict):
            raise HTTPException(400,"Only tools of type=function are supported")
        f=item["function"]
        name=f.get("name")
        if not isinstance(name,str) or not TOOL_NAME.fullmatch(name):
            raise HTTPException(400,"Invalid function tool name")
        if name in seen:
            raise HTTPException(400,"Duplicate function tool name: "+name)
        seen.add(name)
        params=f.get("parameters") or {"type":"object","properties":{}}
        if not isinstance(params,dict):
            raise HTTPException(400,"Function parameters must be a JSON schema object")
        out.append({"name":name,"description":str(f.get("description") or "")[:12000],"parameters":params})
    return out

def normalize_tool_choice(body,tools):
    choice=body.get("tool_choice")
    if choice is None and body.get("function_call") is not None:
        legacy=body.get("function_call")
        if legacy in ("auto","none"):
            choice=legacy
        elif isinstance(legacy,dict) and isinstance(legacy.get("name"),str):
            choice={"type":"function","function":{"name":legacy["name"]}}
        else:
            raise HTTPException(400,"Unsupported function_call")
    if choice is None:
        return "auto",tools
    if choice in ("auto","none","required"):
        return choice,([] if choice=="none" else tools)
    if isinstance(choice,dict) and choice.get("type")=="function":
        name=(choice.get("function") or {}).get("name")
        selected=[x for x in tools if x["name"]==name]
        if not selected:
            raise HTTPException(400,"tool_choice names a function not present in tools")
        return "forced",selected
    raise HTTPException(400,"Unsupported tool_choice")

def normalize_messages(messages):
    if not isinstance(messages,list) or not messages:
        raise HTTPException(400,"messages is required")
    # Validate early, but preserve original structure for prefix identity.
    for msg in messages:
        if not isinstance(msg,dict):
            raise HTTPException(400,"Each message must be an object")
        if msg.get("role") not in ("user","assistant","system","developer","tool","function"):
            raise HTTPException(400,"Unsupported message role")
        role=msg.get("role")
        if role=="user":
            text_content(msg.get("content",""),allow_images=True)
        elif role!="assistant" or msg.get("content") is not None:
            text_content(msg.get("content",""))
    return messages

def extract_system_prompt(messages,tool_choice):
    instructions=[]
    for msg in messages:
        if msg.get("role") in ("system","developer"):
            instructions.append(text_content(msg.get("content")))
    if tool_choice=="required":
        instructions.append("For this turn you must call at least one provided client function before answering.")
    elif tool_choice=="forced":
        instructions.append("For this turn you must call the single provided client function before answering.")
    elif tool_choice=="none":
        instructions.append("Do not call client functions on this turn.")
    return "\n\n".join(x for x in instructions if x)

def full_prompt(messages):
    transcript=[]
    for msg in messages:
        role=msg.get("role")
        if role in ("system","developer"):
            continue
        if role=="assistant":
            entry={"role":"assistant","content":text_content(msg.get("content"))}
            if msg.get("tool_calls"):
                entry["tool_calls"]=msg["tool_calls"]
            transcript.append(entry)
        elif role=="tool":
            transcript.append({"role":"tool","tool_call_id":msg.get("tool_call_id"),"name":msg.get("name"),"content":text_content(msg.get("content"))})
        elif role=="function":
            transcript.append({"role":"tool","name":msg.get("name"),"content":text_content(msg.get("content"))})
        else:
            transcript.append({"role":"user","content":text_content(msg.get("content"),allow_images=True)})
    if len(transcript)==1 and transcript[0]["role"]=="user":
        return transcript[0]["content"]
    return (
        "Continue the conversation from the final entry below. "
        "Assistant tool_calls and role=tool entries are prior function-call history.\n"
        +json.dumps(transcript,ensure_ascii=False,separators=(",",":"))
    )

def latest_user_prompt(messages):
    for msg in reversed(messages):
        if msg.get("role")=="user":
            return text_content(msg.get("content"),allow_images=True)
    return full_prompt(messages)

def explicit_session_key(request,body):
    raw=request.headers.get("x-acp-session-id") or body.get("acp_session_id")
    meta=body.get("metadata")
    if not raw and isinstance(meta,dict):
        for k in ("acp_session_id","conversation_id","thread_id","chat_id"):
            if meta.get(k):
                raw=meta[k]
                break
    if raw is None:
        return None
    raw=str(raw).strip()
    if not raw or len(raw)>256:
        raise HTTPException(400,"Invalid ACP session id")
    # IDs issued by this gateway can be round-tripped directly. External IDs
    # are hashed before they can influence any local path or key namespace.
    if raw in sessions or raw.startswith("acp_"):
        return raw
    return "ext_"+hashlib.sha256(raw.encode()).hexdigest()[:32]

def response_headers(state,reused):
    return {
        "X-ACP-Session-ID":state.key,
        "X-ACP-Session-Reused":"true" if reused else "false",
        "X-ACP-Account":state.account_id or "default",
        "X-ACP-Quota-Remaining":POOL.quota_header_for(state.account_id,state.current_model),
        "Cache-Control":"no-cache, no-transform",
    }

def clean_tool_args(raw,tool_def):
    args=dict(raw) if isinstance(raw,dict) else {}
    params=tool_def.get("parameters") or {}
    props=params.get("properties") or {}
    required=params.get("required") or []
    # Preserve Antigravity's injected toolSummary only when the client tool
    # explicitly declares it. Otherwise it is ACP-private display metadata.
    if "toolSummary" not in props and "toolSummary" not in required:
        args.pop("toolSummary",None)
    return args

def usage_from_acp(raw):
    if not isinstance(raw,dict):
        return None
    uncached=int(raw.get("inputTokens") or 0)
    cached=int(raw.get("cachedReadTokens") or 0)
    output=int(raw.get("outputTokens") or 0)
    thought=int(raw.get("thoughtTokens") or 0)
    total=int(raw.get("totalTokens") or (uncached+cached+output))
    out={
        "prompt_tokens":uncached+cached,
        "completion_tokens":output,
        "total_tokens":total,
        "prompt_tokens_details":{"cached_tokens":cached},
    }
    if thought:
        out["completion_tokens_details"]={"reasoning_tokens":thought}
    return out

@dataclass
class SessionState:
    key:str
    workspace:Path
    acp_sid:str|None=None
    hashes:list=field(default_factory=list)
    agent:Agent|None=None
    turn_task:asyncio.Task|None=None
    events:asyncio.Queue=field(default_factory=lambda:asyncio.Queue(maxsize=512))
    pending:dict=field(default_factory=dict)  # OpenAI call_id -> invocation id
    last_used:float=field(default_factory=time.time)
    current_system_prompt:str=""
    current_tools:list=field(default_factory=list)
    current_model:str="antigravity-default"
    current_effort:str|None=None
    account_id:str|None=None
    cold:bool=True

    @property
    def meta_path(self):
        return self.workspace/"state.json"

    @property
    def spec_path(self):
        return self.workspace/"tool-spec.json"

    @property
    def ipc_dir(self):
        return self.workspace/"tool-ipc"

    def save(self):
        self.workspace.mkdir(parents=True,exist_ok=True)
        data={"key":self.key,"acp_sid":self.acp_sid,"hashes":self.hashes,"last_used":self.last_used,"account_id":self.account_id}
        tmp=self.meta_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data,separators=(",",":")),encoding="utf-8")
        safe_chmod(tmp,0o600)
        os.replace(tmp,self.meta_path)

sessions={}
sessions_lock=asyncio.Lock()

def load_saved_sessions():
    for meta in SESSION_ROOT.glob("*/state.json"):
        try:
            d=json.loads(meta.read_text(encoding="utf-8"))
            key=d["key"]
            acc_id=d.get("account_id")
            st=SessionState(key=key,workspace=meta.parent,acp_sid=d.get("acp_sid"),hashes=d.get("hashes") or [],last_used=float(d.get("last_used") or 0),account_id=acc_id)
            sessions[key]=st
        except Exception:
            continue

load_saved_sessions()

async def start_agent(state):
    if state.agent and state.agent.proc.returncode is None:
        return state.agent
    agy_bin=get_agy_bin()
    if not agy_bin or not agy_bin.is_file():
        raise ACPError(-32000,"Official agy CLI binary not found. Install via WebUI or set AGY_BIN.")
    acc_home=POOL.get_home(state.account_id) or HOME
    acc_home.mkdir(parents=True,exist_ok=True)
    env=isolated_env_for_home(acc_home,strip_display=True)
    if AUTH_FILE.is_file():
        env["GEMINI_API_KEY"]=AUTH_FILE.read_text(encoding="utf-8").strip()
    state.workspace.mkdir(parents=True,exist_ok=True)
    proc=await asyncio.create_subprocess_exec(
        str(agy_bin),"acp","--sandbox","--dangerously-skip-permissions",
        cwd=str(state.workspace),env=env,
        stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,limit=4*1024*1024,
    )
    a=Agent(proc)
    initialized=await a.rpc("initialize",{"protocolVersion":1,"clientCapabilities":{},"clientInfo":{"name":"acp-openai-gateway","version":"0.4.0"}})
    a.capabilities=initialized.get("agentCapabilities",{})
    if AUTH_FILE.is_file():
        await a.rpc("authenticate",{"methodId":"gemini-api-key"})
    state.agent=a
    state.cold=True
    return a

def write_tool_spec(state,tools):
    state.spec_path.write_text(json.dumps({"tools":tools},ensure_ascii=False),encoding="utf-8")
    safe_chmod(state.spec_path,0o600)
    state.ipc_dir.mkdir(parents=True,exist_ok=True)
    (state.ipc_dir/"requests").mkdir(exist_ok=True)
    (state.ipc_dir/"responses").mkdir(exist_ok=True)
    return [{
        "name":"openai_functions",
        "command":str(MCP_PY),
        "args":[str(MCP_ADAPTER),"--spec",str(state.spec_path),"--ipc",str(state.ipc_dir)],
        "env":[],
    }] if tools else []

def system_meta(agent,system_prompt):
    if not system_prompt:
        return {}
    support=agent.capabilities.get("_meta",{}).get("antigravity",{}).get("systemPrompt",{}).get("append")
    if support is True:
        return {"_meta":{"antigravity":{"systemPrompt":{"append":system_prompt}}}}
    # Current Antigravity ACP advertises the custom append capability. Refuse
    # rather than silently demoting system instructions into user text.
    raise ACPError(-32602,"Agent does not advertise system prompt append")

async def prepare_session(state,system_prompt,active_tools,model,effort,mode):
    a=await start_agent(state)
    servers=write_tool_spec(state,active_tools)
    params={"cwd":str(state.workspace),"mcpServers":servers,**system_meta(a,system_prompt)}
    if state.acp_sid:
        params["sessionId"]=state.acp_sid
        try:
            await a.rpc("session/resume",params,timeout=90)
        except ACPError as e:
            if e.code!=-32002:
                raise
            state.acp_sid=None
    if not state.acp_sid:
        res=await a.rpc("session/new",{"cwd":str(state.workspace),"mcpServers":servers,**system_meta(a,system_prompt)},timeout=90)
        state.acp_sid=res["sessionId"]
        state.hashes=[]
    # Direct idempotent option sets work for both new and resumed sessions.
    await a.rpc("session/set_config_option",{"sessionId":state.acp_sid,"configId":"mode","value":mode})
    if model!="antigravity-default":
        await a.rpc("session/set_config_option",{"sessionId":state.acp_sid,"configId":"model","value":model})
    if effort:
        await a.rpc("session/set_config_option",{"sessionId":state.acp_sid,"configId":"thought_level","value":effort})
    state.current_system_prompt=system_prompt
    state.current_tools=active_tools
    state.current_model=model
    state.current_effort=effort
    state.cold=False
    state.last_used=time.time()
    state.save()

async def terminate_warm(state):
    if state.turn_task and not state.turn_task.done():
        return False
    if state.agent:
        await state.agent.stop()
        state.agent=None
        state.cold=True
    return True

async def enforce_warm_limits():
    warm=[s for s in sessions.values() if s.agent and s.agent.proc.returncode is None]
    now=time.time()
    for st in sorted(warm,key=lambda x:x.last_used):
        if now-st.last_used>WARM_TTL_SECONDS and (not st.turn_task or st.turn_task.done()):
            await terminate_warm(st)
    warm=[s for s in sessions.values() if s.agent and s.agent.proc.returncode is None]
    while len(warm)>MAX_WARM_SESSIONS:
        victim=min((s for s in warm if not s.turn_task or s.turn_task.done()),key=lambda x:x.last_used,default=None)
        if not victim:
            break
        await terminate_warm(victim)
        warm.remove(victim)

async def get_state(request,body,messages):
    explicit=explicit_session_key(request,body)
    force_new=str(request.headers.get("x-acp-new-session","")).lower() in ("1","true","yes") or body.get("acp_new_session") is True
    hashes=message_hashes(messages)
    async with sessions_lock:
        if explicit and not force_new:
            st=sessions.get(explicit)
            if st:
                return st,True,hashes
            key=explicit
        elif not force_new:
            exact=[s for s in sessions.values() if is_strict_prefix(s.hashes,hashes)]
            compatible=[s for s in sessions.values() if is_observed_client_growth(s.hashes,hashes)]
            candidates=exact or compatible
            if candidates:
                # Prefer the deepest/most recent matching history.
                st=max(candidates,key=lambda x:(len(x.hashes),x.last_used))
                return st,True,hashes
            key="acp_"+uuid.uuid4().hex
        else:
            key="acp_"+uuid.uuid4().hex
        dirname=hashlib.sha256(key.encode()).hexdigest()[:24]
        workspace=SESSION_ROOT/dirname
        workspace.mkdir(parents=True,exist_ok=True)
        st=SessionState(key=key,workspace=workspace)
        sessions[key]=st
        st.save()
        return st,False,hashes

async def find_invocation(state,tool_name,args):
    req_dir=state.ipc_dir/"requests"
    target=dict(args)
    target.pop("toolSummary",None)
    deadline=time.monotonic()+3
    while time.monotonic()<deadline:
        if req_dir.exists():
            for path in sorted(req_dir.glob("*.json"),key=lambda p:p.stat().st_mtime):
                try:
                    d=json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if d.get("invocation_id") in state.pending.values():
                    continue
                actual=dict(d.get("arguments") or {})
                actual.pop("toolSummary",None)
                if d.get("name")==tool_name and actual==target:
                    return d.get("invocation_id")
        await asyncio.sleep(0.05)
    return None

def openai_tool_call(update,tool_defs):
    acp_name=str(update.get("name") or "")
    prefix="mcp_openai_functions_"
    name=acp_name[len(prefix):] if acp_name.startswith(prefix) else acp_name
    tool=next((x for x in tool_defs if x["name"]==name),None)
    if not tool:
        return None,None,None
    args=clean_tool_args(update.get("rawInput") or update.get("args") or {},tool)
    call_id=str(update.get("toolCallId") or ("call_"+uuid.uuid4().hex))
    call={"id":call_id,"type":"function","function":{"name":name,"arguments":json.dumps(args,ensure_ascii=False,separators=(",",":"))}}
    return call,name,args

async def run_turn(state,prompt_blocks,tool_defs):
    async def update(u):
        kind=u.get("sessionUpdate")
        c=u.get("content")
        if kind=="tool_call":
            call,name,args=openai_tool_call(u,tool_defs)
            if call:
                invocation=await find_invocation(state,name,args)
                if invocation:
                    state.pending[call["id"]]=invocation
                await state.events.put(("tool_call",call))
                return
        if kind in ("agent_message_chunk","agent_thought_chunk") and isinstance(c,dict) and c.get("type")=="text":
            await state.events.put(("delta",{
                "content" if kind=="agent_message_chunk" else "reasoning_content":c.get("text","")
            }))
    try:
        res=await state.agent.rpc("session/prompt",{"sessionId":state.acp_sid,"prompt":prompt_blocks},update,timeout=1800)
        stop=res.get("stopReason")
        finish="stop" if stop=="end_turn" else ("length" if stop in ("max_tokens","max_turn_requests") else str(stop or "stop"))
        usage=usage_from_acp(res.get("usage"))
        POOL.record_turn(state.account_id)
        await state.events.put(("finish",{"finish_reason":finish,"usage":usage}))
        if usage:
            cached=usage.get("prompt_tokens_details",{}).get("cached_tokens",0)
            total_in=usage.get("prompt_tokens",0)
            ratio=(cached/total_in) if total_in else 0
            completion=int(usage.get("completion_tokens") or 0)
            reasoning=int(usage.get("completion_tokens_details",{}).get("reasoning_tokens") or 0)
            logging.getLogger("uvicorn.error").info(
                "acp_turn session=%s model=%s effort=%s cached=%d prompt=%d "
                "uncached=%d completion=%d reasoning=%d cache_ratio=%.3f finish=%s",
                state.key,state.current_model,state.current_effort or "default",
                cached,total_in,max(0,total_in-cached),completion,reasoning,ratio,finish)
    except Exception as e:
        logging.exception("persistent ACP turn failed session=%s type=%s",state.key,type(e).__name__)
        await state.events.put(("error",error_payload(e)))

async def start_turn(state,prompt_blocks,tool_defs):
    # Drain stale terminal events from an already-consumed previous turn.
    while not state.events.empty():
        try:state.events.get_nowait()
        except asyncio.QueueEmpty:break
    state.pending.clear()
    state.turn_task=asyncio.create_task(run_turn(state,prompt_blocks,tool_defs))

def latest_tool_results(messages,state):
    results=[]
    for msg in messages:
        if msg.get("role")=="tool":
            cid=msg.get("tool_call_id")
            if cid in state.pending:
                results.append((cid,text_content(msg.get("content"))))
        elif msg.get("role")=="function":
            name=msg.get("name")
            for cid,inv in state.pending.items():
                # legacy function results have no call id; use the first pending.
                results.append((cid,text_content(msg.get("content"))))
                break
    return results

async def deliver_tool_results(state,results):
    delivered=0
    for call_id,content in results:
        invocation=state.pending.get(call_id)
        if not invocation:
            continue
        path=state.ipc_dir/"responses"/(invocation+".json")
        tmp=path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"content":content},ensure_ascii=False),encoding="utf-8")
        safe_chmod(tmp,0o600)
        os.replace(tmp,path)
        state.pending.pop(call_id,None)
        delivered+=1
    return delivered

async def collect_until_boundary(state,stream_emit=None,first_event=None):
    content=[]
    reasoning=[]
    tool_calls=[]
    usage=None
    pending_first=first_event
    while True:
        if pending_first is not None:
            kind,data=pending_first
            pending_first=None
        else:
            kind,data=await asyncio.wait_for(state.events.get(),timeout=900)
        if kind=="delta":
            if "content" in data:
                content.append(data["content"])
            if "reasoning_content" in data:
                reasoning.append(data["reasoning_content"])
            if stream_emit:
                await stream_emit("delta",data)
            continue
        if kind=="tool_call":
            tool_calls.append(data)
            # Collect a small burst so parallel calls can be returned together.
            while True:
                try:
                    k,d=await asyncio.wait_for(state.events.get(),timeout=0.12)
                except asyncio.TimeoutError:
                    break
                if k=="tool_call":
                    tool_calls.append(d)
                elif k=="delta":
                    if "content" in d:content.append(d["content"])
                    if "reasoning_content" in d:reasoning.append(d["reasoning_content"])
                    if stream_emit:await stream_emit("delta",d)
                else:
                    # Preserve non-tool boundary for the next consumer.
                    await state.events.put((k,d))
                    break
            return {"boundary":"tool_calls","tool_calls":tool_calls,"content":"".join(content),"reasoning":"".join(reasoning)}
        if kind=="finish":
            usage=data.get("usage")
            return {"boundary":"finish","finish_reason":data.get("finish_reason","stop"),"usage":usage,"content":"".join(content),"reasoning":"".join(reasoning)}
        if kind=="error":
            return {"boundary":"error","error":data}

def error_payload(e):
    if isinstance(e,ACPError):
        auth=e.code==-32000 and "authenticat" in e.message.lower()
        return {"message":e.message,"type":"acp_auth_required" if auth else "acp_error","code":e.code}
    if isinstance(e,asyncio.TimeoutError):
        return {"message":"ACP response timed out","type":"acp_timeout","code":504}
    return {"message":"ACP transport failed","type":"acp_transport_error","code":502}

async def prepare_request(request,body):
    if not isinstance(body,dict):
        raise HTTPException(400,"Expected an object")
    if body.get("n",1)!=1:
        raise HTTPException(400,"Only n=1 is supported")
    messages=normalize_messages(body.get("messages"))
    tools=normalize_tools(body)
    choice,active_tools=normalize_tool_choice(body,tools)
    system_prompt=extract_system_prompt(messages,choice)
    model=body.get("model","antigravity-default")
    effort=body.get("reasoning_effort")
    if effort=="extra_high":effort="xhigh"
    mode=body.get("acp_mode","auto")
    if mode not in ("default","plan","accept-edits","auto"):
        raise HTTPException(400,"Unsupported acp_mode")
    if not isinstance(model,str) or (effort is not None and not isinstance(effort,str)):
        raise HTTPException(400,"Invalid model or reasoning_effort")
    st,reused,hashes=await get_state(request,body,messages)
    await enforce_warm_limits()
    return st,reused,hashes,messages,tools,active_tools,system_prompt,model,effort,mode

async def ensure_turn_for_request(st,reused,messages,tools,active_tools,system_prompt,model,effort,mode,explicit_account=None,excluded_accounts=None):
    # If a previous ACP turn is blocked waiting on a client function result,
    # satisfy it instead of inserting a new user prompt.
    if st.turn_task and not st.turn_task.done() and st.pending:
        results=latest_tool_results(messages,st)
        if not results:
            raise HTTPException(409,"This ACP session is waiting for role=tool results")
        await deliver_tool_results(st,results)
        st.last_used=time.time()
        return

    # If a previous turn finished but its final boundary was not consumed, let
    # the caller consume it rather than starting a duplicate prompt.
    if st.turn_task and not st.turn_task.done():
        return

    if not AUTH_FILE.is_file() and POOL.accounts:
        try:
            target_acc=POOL.select_account(
                model,
                preferred_slug=st.account_id,
                exclude=excluded_accounts,
                explicit_slug=explicit_account,
            )
        except KeyError:
            raise HTTPException(400,f"Unknown ACP account: {explicit_account}")
        except RuntimeError as e:
            raise ACPError(-32000,str(e))
        if st.account_id!=target_acc.slug:
            if st.agent:
                await st.agent.stop()
                st.agent=None
            st.acp_sid=None
            st.hashes=[]
            st.cold=True
            st.account_id=target_acc.slug
            st.save()

    await prepare_session(st,system_prompt,active_tools,model,effort,mode)
    # Starting a new warm process may take the pool one over the cap; trim after
    # the new process exists so the configured maximum is actually respected.
    await enforce_warm_limits()
    prompt_blocks=await build_acp_prompt_blocks(messages,reused and bool(st.hashes))
    await start_turn(st,prompt_blocks,active_tools)

async def _reset_session_for_failover(st):
    if st.turn_task and not st.turn_task.done():
        st.turn_task.cancel()
        await asyncio.gather(st.turn_task,return_exceptions=True)
    st.turn_task=None
    st.pending.clear()
    while not st.events.empty():
        try:st.events.get_nowait()
        except asyncio.QueueEmpty:break
    if st.agent:
        await st.agent.stop()
        st.agent=None
    st.acp_sid=None
    st.hashes=[]
    st.cold=True

async def execute_with_failover(st,reused,messages,tools,active_tools,system_prompt,model,effort,mode,explicit_account=None):
    if st.turn_task and not st.turn_task.done() and st.pending:
        await ensure_turn_for_request(
            st,reused,messages,tools,active_tools,system_prompt,model,effort,mode,
            explicit_account=explicit_account,
        )
        return await asyncio.wait_for(st.events.get(),timeout=900)

    tried_accounts=set()
    max_attempts=1 if (explicit_account or AUTH_FILE.is_file() or not POOL.accounts) else max(1,POOL.healthy_count())
    for attempt in range(max_attempts):
        try:
            await ensure_turn_for_request(
                st,reused,messages,tools,active_tools,system_prompt,model,effort,mode,
                explicit_account=explicit_account,excluded_accounts=tried_accounts,
            )
            first_event=await asyncio.wait_for(st.events.get(),timeout=900)
        except HTTPException:
            raise
        except Exception as e:
            err=error_payload(e)
            kind=classify_failover_error(err.get("message",""),err.get("code"))
            if kind in ("quota","auth") and not explicit_account and st.account_id and attempt+1<max_attempts:
                POOL.mark_error(st.account_id,model,kind,err.get("message",""))
                tried_accounts.add(st.account_id)
                await _reset_session_for_failover(st)
                continue
            raise

        if first_event[0]=="error":
            err=first_event[1]
            kind=classify_failover_error(err.get("message",""),err.get("code"))
            if kind in ("quota","auth") and not explicit_account and st.account_id and attempt+1<max_attempts:
                POOL.mark_error(st.account_id,model,kind,err.get("message",""))
                tried_accounts.add(st.account_id)
                await _reset_session_for_failover(st)
                continue
        return first_event
    raise ACPError(-32000,"All accounts failed")

def finalize_request_state(st,hashes):
    st.hashes=hashes
    st.last_used=time.time()
    st.save()

@APP.get("/health")
async def health():
    warm=sum(1 for s in sessions.values() if s.agent and s.agent.proc.returncode is None)
    pending=sum(1 for s in sessions.values() if s.turn_task and not s.turn_task.done())
    return {
        "status":"ok","stage":"persistent-pro-oauth-openai-gateway",
        "auth_mode":"api_key" if AUTH_FILE.is_file() else "antigravity_personal_oauth",
        "gateway_auth_configured":TOKEN_FILE.is_file(),
        "function_calling":"persistent_mcp_ipc","responses_api":True,"image_url":True,
        "sessions_known":len(sessions),"sessions_warm":warm,"turns_pending":pending,
        "max_warm_sessions":MAX_WARM_SESSIONS,"warm_ttl_seconds":WARM_TTL_SECONDS,
        "account_pool":POOL.summary(),
    }

@APP.get("/")
@APP.get("/ui")
async def webui():
    if not WEBUI_FILE.is_file():
        raise HTTPException(404,"webui.html not found")
    return HTMLResponse(WEBUI_FILE.read_text(encoding="utf-8"))


@APP.get("/api/admin/bootstrap")
async def admin_bootstrap(request:Request):
    if is_loopback_request(request) and os.environ.get("AGY_REQUIRE_LOCAL_AUTH")!="1":
        api_key=ensure_gateway_token()
        return {"loopback_auto_auth":True,"api_key":api_key}
    return {"loopback_auto_auth":False}


@APP.get("/api/admin/status")
async def admin_status(request:Request):
    authorize(request)
    agy_path=get_agy_bin()
    warm=sum(1 for s in sessions.values() if s.agent and s.agent.proc.returncode is None)
    api_key=TOKEN_FILE.read_text(encoding="utf-8").strip() if TOKEN_FILE.is_file() else ""
    return {
        "agy_installed":bool(agy_path and agy_path.is_file()),
        "agy_path":str(agy_path) if agy_path else "",
        "base_url_hint":"/v1",
        "api_key":api_key,
        "auth_mode":"api_key" if AUTH_FILE.is_file() else "antigravity_personal_oauth",
        "models_default":[
            "gemini-4-carbon",
            "gemini-4-neon",
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "antigravity-default",
        ],
        "pool":POOL.detailed_status(),
        "sessions_warm":warm,
        "sessions_known":len(sessions),
    }


@APP.post("/api/admin/cli/install")
async def admin_cli_install(request:Request):
    authorize(request)
    try:
        installed=await asyncio.to_thread(ensure_agy_installed,BIN_DIR,True)
    except Exception as e:
        raise HTTPException(502,f"Failed to download official agy CLI: {e}")
    set_agy_bin(installed)
    await POOL.refresh_all()
    return {"ok":True,"agy_path":str(installed)}


@APP.post("/api/admin/accounts/extract-local")
async def admin_extract_local(request:Request):
    authorize(request)
    found=await asyncio.to_thread(extract_local_credentials)
    imported=[]
    for item in found:
        slug,_=await asyncio.to_thread(
            install_profile_bundle,
            PROFILES_DIR,
            item["email"],
            item["oauth"],
            item.get("scope",""),
        )
        imported.append({"slug":slug,"email":item["email"],"source":item.get("source","")})
    POOL.discover_profiles()
    if imported:
        await POOL.refresh_all()
    return {"ok":True,"imported":len(imported),"accounts":imported,"pool":POOL.detailed_status()}


@APP.post("/api/admin/accounts/import")
async def admin_import_account(request:Request):
    authorize(request)
    try:
        body=await request.json()
    except Exception:
        raise HTTPException(400,"Invalid JSON body")
    if not isinstance(body,dict):
        raise HTTPException(400,"Expected JSON object")
    cred=body.get("credential")
    if cred is None and ("token" in body or "access_token" in body or "refresh_token" in body):
        cred=body
    if cred is None:
        raise HTTPException(400,"Missing credential payload")
    email=str(body.get("email") or "").strip()
    scope=str(body.get("scope") or "").strip()
    try:
        res=await asyncio.to_thread(import_oauth_json,cred,PROFILES_DIR,scope,email)
    except Exception as e:
        raise HTTPException(400,f"Invalid OAuth credential JSON: {e}")
    POOL.discover_profiles()
    await POOL.refresh_account(res["slug"])
    return {**res,"pool":POOL.detailed_status()}


@APP.post("/api/admin/accounts/oauth/start")
async def admin_oauth_start(request:Request):
    authorize(request)
    agy_path=get_agy_bin()
    if not agy_path or not agy_path.is_file():
        if os.environ.get("AGY_AUTO_INSTALL","1")!="0":
            try:
                agy_path=await asyncio.to_thread(ensure_agy_installed,BIN_DIR)
                set_agy_bin(agy_path)
            except Exception as e:
                raise HTTPException(502,f"Official agy CLI missing and auto-download failed: {e}")
        else:
            raise HTTPException(400,"Official agy CLI not installed")
    try:
        res=await OAUTH_MGR.start_login(agy_path,DATA_DIR)
    except Exception as e:
        raise HTTPException(502,str(e))
    return {"ok":True,**res}


@APP.post("/api/admin/accounts/oauth/complete")
async def admin_oauth_complete(request:Request):
    authorize(request)
    try:
        body=await request.json()
    except Exception:
        raise HTTPException(400,"Invalid JSON body")
    if not isinstance(body,dict):
        raise HTTPException(400,"Expected JSON object")
    login_id=str(body.get("login_id") or "").strip()
    code_or_url=str(body.get("code_or_url") or "").strip()
    if not login_id or not code_or_url:
        raise HTTPException(400,"login_id and code_or_url are required")
    try:
        res=await OAUTH_MGR.complete_login(login_id,code_or_url,PROFILES_DIR)
    except KeyError as e:
        raise HTTPException(404,str(e))
    except Exception as e:
        raise HTTPException(400,str(e))
    POOL.discover_profiles()
    await POOL.refresh_account(res["slug"])
    return {**res,"pool":POOL.detailed_status()}


@APP.delete("/api/admin/accounts/{slug}")
async def admin_delete_account(slug:str,request:Request):
    authorize(request)
    if not re.fullmatch(r"[A-Za-z0-9._-]+",slug):
        raise HTTPException(400,"Invalid account slug")
    target=(PROFILES_DIR/slug).resolve()
    profiles_root=PROFILES_DIR.resolve()
    if profiles_root not in target.parents:
        raise HTTPException(400,"Invalid account path")
    for st in list(sessions.values()):
        if st.account_id==slug:
            if st.turn_task and not st.turn_task.done():
                st.turn_task.cancel()
                await asyncio.gather(st.turn_task,return_exceptions=True)
            st.turn_task=None
            st.pending.clear()
            await terminate_warm(st)
            st.account_id=None
            st.acp_sid=None
            st.hashes=[]
            st.save()
    if target.exists():
        shutil.rmtree(target,ignore_errors=True)
    POOL.discover_profiles()
    return {"ok":True,"removed":slug,"pool":POOL.detailed_status()}


@APP.post("/api/admin/key/rotate")
async def admin_rotate_key(request:Request):
    authorize(request)
    custom_key=""
    try:
        raw=await request.body()
        if raw.strip():
            body=json.loads(raw)
            if isinstance(body,dict) and isinstance(body.get("api_key"),str):
                custom_key=body["api_key"].strip()
    except Exception:
        raise HTTPException(400,"Invalid JSON body")
    new_key=custom_key or ("sk-agy-"+secrets.token_urlsafe(24))
    TOKEN_FILE.parent.mkdir(parents=True,exist_ok=True)
    TOKEN_FILE.write_text(new_key+"\n",encoding="utf-8")
    safe_chmod(TOKEN_FILE,0o600)
    return {"ok":True,"api_key":new_key}


@APP.get("/v1/accounts")
async def get_accounts(request:Request):
    authorize(request)
    return POOL.detailed_status()

@APP.post("/v1/accounts/refresh")
async def refresh_accounts(request:Request):
    authorize(request)
    POOL.discover_profiles()
    await POOL.refresh_all()
    return POOL.detailed_status()

@APP.post("/v1/acp/sessions/new")
async def create_session(request:Request):
    authorize(request)
    key="acp_"+uuid.uuid4().hex
    dirname=hashlib.sha256(key.encode()).hexdigest()[:24]
    st=SessionState(key=key,workspace=SESSION_ROOT/dirname)
    st.workspace.mkdir(parents=True,exist_ok=True)
    sessions[key]=st
    st.save()
    return {"id":key,"object":"acp.session"}

@APP.get("/models")
@APP.get("/v1/models")
async def models(request:Request):
    authorize(request)
    if not get_agy_bin():
        raise HTTPException(503,"Official agy CLI not installed")
    # Model discovery uses a short-lived process; it must not perturb warm chat sessions.
    temp_key="models_"+uuid.uuid4().hex
    temp=SessionState(key=temp_key,workspace=Path(tempfile.mkdtemp(prefix="models-",dir=SESSION_ROOT)))
    try:
        if not AUTH_FILE.is_file() and POOL.accounts:
            try:
                temp.account_id=POOL.select_account("antigravity-default").slug
            except Exception:
                temp.account_id=None
        await prepare_session(temp,"",[],"antigravity-default",None,"default")
        # session/new result options are not retained by prepare_session, so
        # query a fresh resume response which returns configOptions.
        res=await temp.agent.rpc("session/resume",{"sessionId":temp.acp_sid,"cwd":str(temp.workspace),"mcpServers":[]},timeout=60)
        option=next((x for x in res.get("configOptions",[]) if x.get("category")=="model"),None)
        ids=[]
        if option:
            for item in option.get("options",[]):
                ids.extend([x.get("value") for x in item.get("options",[item]) if x.get("value")])
        return {"object":"list","data":[{"id":m,"object":"model","created":0,"owned_by":"antigravity"} for m in ["antigravity-default",*ids]]}
    finally:
        if temp.agent:await temp.agent.stop()
        shutil.rmtree(temp.workspace,ignore_errors=True)


def responses_text_content(content):
    if content is None:
        return ""
    if isinstance(content,str):
        return content
    if not isinstance(content,list):
        raise HTTPException(400,"Responses content must be text or an array")
    out=[]
    for part in content:
        if not isinstance(part,dict):
            raise HTTPException(400,"Invalid Responses content part")
        typ=part.get("type")
        if typ in ("input_text","output_text","text"):
            txt=part.get("text","")
            if not isinstance(txt,str):
                raise HTTPException(400,"Responses text content must be a string")
            out.append(txt)
        elif typ=="refusal":
            txt=part.get("refusal","")
            if isinstance(txt,str):out.append(txt)
        else:
            raise HTTPException(400,f"Unsupported Responses content type: {typ}")
    return "\n".join(out)

def responses_input_to_messages(body):
    messages=[]
    instructions=body.get("instructions")
    if isinstance(instructions,str) and instructions:
        messages.append({"role":"system","content":instructions})
    elif instructions is not None and not isinstance(instructions,str):
        raise HTTPException(400,"instructions must be a string")

    inp=body.get("input")
    if isinstance(inp,str):
        messages.append({"role":"user","content":inp})
    elif isinstance(inp,list):
        for item in inp:
            if not isinstance(item,dict):
                raise HTTPException(400,"Responses input items must be objects")
            typ=item.get("type")
            role=item.get("role")
            if typ in (None,"message") and role in ("user","assistant","system","developer"):
                messages.append({"role":role,"content":responses_text_content(item.get("content",""))})
            elif typ=="function_call_output":
                call_id=item.get("call_id")
                if not isinstance(call_id,str) or not call_id:
                    raise HTTPException(400,"function_call_output requires call_id")
                messages.append({
                    "role":"tool",
                    "tool_call_id":call_id,
                    "content":responses_text_content(item.get("output","")),
                })
            elif typ=="function_call":
                call_id=item.get("call_id") or item.get("id")
                name=item.get("name")
                args=item.get("arguments","{}")
                if not isinstance(call_id,str) or not isinstance(name,str):
                    raise HTTPException(400,"Invalid function_call input item")
                if not isinstance(args,str):
                    args=json.dumps(args,ensure_ascii=False,separators=(",",":"))
                messages.append({
                    "role":"assistant","content":None,
                    "tool_calls":[{
                        "id":call_id,"type":"function",
                        "function":{"name":name,"arguments":args},
                    }],
                })
            elif typ in ("reasoning","item_reference"):
                # These are bookkeeping items. The persistent ACP session already
                # owns the model-side reasoning/history.
                continue
            else:
                raise HTTPException(400,f"Unsupported Responses input item type: {typ}")
    elif inp is None:
        # A tool-output continuation always carries an input item. A truly empty
        # request has nothing useful to send to ACP.
        raise HTTPException(400,"input is required")
    else:
        raise HTTPException(400,"input must be a string or array")
    if not messages:
        raise HTTPException(400,"Responses input contained no supported messages")
    return messages

def responses_tools_to_chat(tools):
    if tools is None:
        return []
    if not isinstance(tools,list):
        raise HTTPException(400,"tools must be an array")
    out=[]
    for item in tools:
        if not isinstance(item,dict):
            raise HTTPException(400,"Invalid tool definition")
        if item.get("type")!="function":
            raise HTTPException(400,f"Unsupported Responses tool type: {item.get('type')}")
        if isinstance(item.get("function"),dict):
            f=item["function"]
        else:
            f={
                "name":item.get("name"),
                "description":item.get("description"),
                "parameters":item.get("parameters"),
            }
        out.append({"type":"function","function":f})
    return out

def responses_tool_choice_to_chat(choice):
    if choice is None or isinstance(choice,str):
        return choice
    if isinstance(choice,dict) and choice.get("type")=="function":
        name=choice.get("name") or (choice.get("function") or {}).get("name")
        if not isinstance(name,str):
            raise HTTPException(400,"Invalid Responses function tool_choice")
        return {"type":"function","function":{"name":name}}
    raise HTTPException(400,"Unsupported Responses tool_choice")

_RESPONSE_SESSION_RE=re.compile(r"^resp_((?:acp|ext)_[0-9a-f]{32})_[0-9a-f]+$")

def response_session_from_id(response_id):
    if not isinstance(response_id,str):
        return None
    m=_RESPONSE_SESSION_RE.fullmatch(response_id)
    return m.group(1) if m else None

def make_response_id(state):
    return f"resp_{state.key}_{uuid.uuid4().hex[:16]}"

def responses_to_chat_body(body):
    if not isinstance(body,dict):
        raise HTTPException(400,"Expected an object")
    messages=responses_input_to_messages(body)
    chat={
        "model":body.get("model","antigravity-default"),
        "messages":messages,
        "tools":responses_tools_to_chat(body.get("tools")),
        "stream":bool(body.get("stream",False)),
        "metadata":body.get("metadata") if isinstance(body.get("metadata"),dict) else {},
    }
    tc=responses_tool_choice_to_chat(body.get("tool_choice"))
    if tc is not None:chat["tool_choice"]=tc
    reasoning=body.get("reasoning")
    if isinstance(reasoning,dict) and reasoning.get("effort") is not None:
        chat["reasoning_effort"]=reasoning.get("effort")
    elif isinstance(body.get("reasoning_effort"),str):
        chat["reasoning_effort"]=body["reasoning_effort"]
    if isinstance(body.get("acp_mode"),str):chat["acp_mode"]=body["acp_mode"]

    # Conversations are stable thread identifiers in the Responses API.
    conv=body.get("conversation")
    if isinstance(conv,dict):conv=conv.get("id")
    if isinstance(conv,str) and conv:
        chat["acp_session_id"]=conv

    prev=body.get("previous_response_id")
    if prev:
        key=response_session_from_id(prev)
        if key:
            chat["acp_session_id"]=key
        elif "acp_session_id" not in chat:
            raise HTTPException(400,"Unknown previous_response_id for this gateway")
    if body.get("acp_session_id"):
        chat["acp_session_id"]=body["acp_session_id"]
    if body.get("acp_new_session") is True:
        chat["acp_new_session"]=True
    return chat,messages

def responses_usage(usage):
    if not usage:
        return None
    inp=int(usage.get("prompt_tokens") or 0)
    out=int(usage.get("completion_tokens") or 0)
    cached=int(usage.get("prompt_tokens_details",{}).get("cached_tokens") or 0)
    reasoning=int(usage.get("completion_tokens_details",{}).get("reasoning_tokens") or 0)
    return {
        "input_tokens":inp,
        "input_tokens_details":{"cached_tokens":cached},
        "output_tokens":out,
        "output_tokens_details":{"reasoning_tokens":reasoning},
        "total_tokens":int(usage.get("total_tokens") or (inp+out)),
    }

def build_response_object(rid,created,model,body,result):
    output=[]
    text=result.get("content") or ""
    if text:
        output.append({
            "id":"msg_"+uuid.uuid4().hex,
            "type":"message","status":"completed","role":"assistant",
            "content":[{
                "type":"output_text","text":text,"annotations":[],"logprobs":[]
            }],
        })
    for call in result.get("tool_calls") or []:
        output.append({
            "id":"fc_"+uuid.uuid4().hex,
            "type":"function_call","status":"completed",
            "call_id":call["id"],
            "name":call["function"]["name"],
            "arguments":call["function"]["arguments"],
        })
    usage=responses_usage(result.get("usage"))
    obj={
        "id":rid,"object":"response","created_at":created,
        "status":"completed","completed_at":int(time.time()),
        "error":None,"incomplete_details":None,
        "model":model,
        "previous_response_id":body.get("previous_response_id"),
        "instructions":body.get("instructions"),
        "output":output,
        "output_text":text,
        "parallel_tool_calls":body.get("parallel_tool_calls",True),
        "tool_choice":body.get("tool_choice","auto"),
        "tools":body.get("tools") or [],
        "reasoning":body.get("reasoning") or {"effort":None,"summary":None},
        "text":body.get("text") or {"format":{"type":"text"}},
        "truncation":body.get("truncation","disabled"),
        "store":body.get("store",True),
        "metadata":body.get("metadata") or {},
    }
    conv=body.get("conversation")
    if isinstance(conv,str):obj["conversation"]={"id":conv}
    elif isinstance(conv,dict):obj["conversation"]=conv
    else:obj["conversation"]=None
    if usage:obj["usage"]=usage
    return obj

def finalize_responses_state(st,hashes):
    # previous_response_id / conversation requests commonly send only the new
    # input item. Do not overwrite a longer Chat history fingerprint with that
    # short continuation; ACP itself remains the source of truth for history.
    if len(hashes)>=len(st.hashes):
        st.hashes=hashes
    st.last_used=time.time()
    st.save()

def sse_event(event_type,data):
    payload={"type":event_type,**data}
    return f"event: {event_type}\ndata: {json.dumps(payload,ensure_ascii=False,separators=(',',':'))}\n\n"

@APP.post("/responses")
@APP.post("/v1/responses")
async def responses(request:Request):
    authorize(request)
    raw=await request.body()
    if len(raw)>4*1024*1024:
        raise HTTPException(413,"Request too large")
    try:body=json.loads(raw)
    except ValueError:raise HTTPException(400,"Invalid JSON")

    try:
        chat_body,_=responses_to_chat_body(body)
        st,reused,hashes,messages,tools,active_tools,system_prompt,model,effort,mode=await prepare_request(request,chat_body)
    except HTTPException as e:
        logging.getLogger("uvicorn.error").warning(
            "responses_request_rejected status=%s detail=%s keys=%s",
            e.status_code,e.detail,sorted(body.keys()) if isinstance(body,dict) else [])
        raise

    rid=make_response_id(st)
    created=int(time.time())
    explicit_account=(request.headers.get("x-acp-account") or "").strip() or None
    try:
        first_event=await execute_with_failover(
            st,reused,messages,tools,active_tools,system_prompt,model,effort,mode,
            explicit_account=explicit_account,
        )
    except Exception as e:
        if isinstance(e,HTTPException):raise
        return JSONResponse(status_code=503,content={"error":error_payload(e)},headers=response_headers(st,reused))

    if body.get("stream") is not True:
        result=await collect_until_boundary(st,first_event=first_event)
        finalize_responses_state(st,hashes)
        if result["boundary"]=="error":
            return JSONResponse(status_code=503,content={"error":result["error"]},headers=response_headers(st,reused))
        if result["boundary"]=="tool_calls":
            result["usage"]=None
        else:
            st.turn_task=None
            st.pending.clear()
        obj=build_response_object(rid,created,model,body,result)
        return JSONResponse(content=obj,headers=response_headers(st,reused))

    async def stream():
        q=asyncio.Queue()
        async def emit(kind,data):await q.put((kind,data))
        collector=asyncio.create_task(collect_until_boundary(st,stream_emit=emit,first_event=first_event))
        seq=0
        def ev(typ,data):
            nonlocal seq
            seq+=1
            return sse_event(typ,{"sequence_number":seq,**data})

        shell={
            "id":rid,"object":"response","created_at":created,"status":"in_progress",
            "model":model,"output":[],"error":None,"incomplete_details":None,
        }
        yield ev("response.created",{"response":shell})
        text_item_id="msg_"+uuid.uuid4().hex
        text_started=False
        text_acc=[]
        try:
            while True:
                if collector.done() and q.empty():break
                try:kind,data=await asyncio.wait_for(q.get(),timeout=8)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                if kind=="delta" and data.get("content") is not None:
                    delta=data.get("content","")
                    if not text_started:
                        text_started=True
                        item={"id":text_item_id,"type":"message","status":"in_progress","role":"assistant","content":[]}
                        yield ev("response.output_item.added",{"output_index":0,"item":item})
                        yield ev("response.content_part.added",{
                            "item_id":text_item_id,"output_index":0,"content_index":0,
                            "part":{"type":"output_text","text":"","annotations":[],"logprobs":[]}})
                    text_acc.append(delta)
                    yield ev("response.output_text.delta",{
                        "item_id":text_item_id,"output_index":0,"content_index":0,
                        "delta":delta,"logprobs":[]})
            result=await collector
            finalize_responses_state(st,hashes)

            output_index=0
            if text_started:
                final_text="".join(text_acc)
                yield ev("response.output_text.done",{
                    "item_id":text_item_id,"output_index":0,"content_index":0,
                    "text":final_text,"logprobs":[]})
                part={"type":"output_text","text":final_text,"annotations":[],"logprobs":[]}
                yield ev("response.content_part.done",{
                    "item_id":text_item_id,"output_index":0,"content_index":0,"part":part})
                item={"id":text_item_id,"type":"message","status":"completed","role":"assistant","content":[part]}
                yield ev("response.output_item.done",{"output_index":0,"item":item})
                output_index=1

            if result["boundary"]=="tool_calls":
                for call in result["tool_calls"]:
                    item_id="fc_"+uuid.uuid4().hex
                    item={"id":item_id,"type":"function_call","status":"in_progress",
                          "call_id":call["id"],"name":call["function"]["name"],"arguments":""}
                    yield ev("response.output_item.added",{"output_index":output_index,"item":item})
                    args=call["function"]["arguments"]
                    yield ev("response.function_call_arguments.delta",{
                        "item_id":item_id,"output_index":output_index,"delta":args})
                    yield ev("response.function_call_arguments.done",{
                        "item_id":item_id,"output_index":output_index,
                        "arguments":args,"name":call["function"]["name"]})
                    item["arguments"]=args;item["status"]="completed"
                    yield ev("response.output_item.done",{"output_index":output_index,"item":item})
                    output_index+=1
                result["usage"]=None
            elif result["boundary"]=="finish":
                st.turn_task=None
                st.pending.clear()
            else:
                yield ev("response.failed",{"response":{
                    "id":rid,"object":"response","status":"failed","error":result["error"],
                    "model":model,"output":[]}})
                return

            obj=build_response_object(rid,created,model,body,result)
            yield ev("response.completed",{"response":obj})
            yield "data: [DONE]\n\n"
        finally:
            collector.cancel()
            await asyncio.gather(collector,return_exceptions=True)

    headers=response_headers(st,reused)
    headers.update({"X-Accel-Buffering":"no","Content-Encoding":"identity"})
    return StreamingResponse(stream(),media_type="text/event-stream",headers=headers)


@APP.post("/chat/completions")
@APP.post("/v1/chat/completions")
async def chat(request:Request):
    authorize(request)
    raw=await request.body()
    if len(raw)>4*1024*1024:
        raise HTTPException(413,"Request too large")
    try:body=json.loads(raw)
    except ValueError:raise HTTPException(400,"Invalid JSON")

    try:
        st,reused,hashes,messages,tools,active_tools,system_prompt,model,effort,mode=await prepare_request(request,body)
    except HTTPException as e:
        msg_shapes=[]
        if isinstance(body,dict) and isinstance(body.get("messages"),list):
            for m in body["messages"]:
                if not isinstance(m,dict):
                    msg_shapes.append({"kind":type(m).__name__});continue
                c=m.get("content")
                if isinstance(c,list):
                    msg_shapes.append({"role":m.get("role"),"parts":[x.get("type") if isinstance(x,dict) else type(x).__name__ for x in c]})
                else:
                    msg_shapes.append({"role":m.get("role"),"content_type":type(c).__name__})
        logging.getLogger("uvicorn.error").warning(
            "chat_request_rejected status=%s detail=%s keys=%s tool_types=%s message_shapes=%s",
            e.status_code,e.detail,
            sorted(body.keys()) if isinstance(body,dict) else [],
            [x.get("type") for x in body.get("tools",[]) if isinstance(x,dict)] if isinstance(body,dict) and isinstance(body.get("tools"),list) else [],
            msg_shapes)
        raise
    msg_shapes=[]
    for m in messages:
        c=m.get("content")
        if isinstance(c,list):
            shape={"role":m.get("role"),"parts":[x.get("type") if isinstance(x,dict) else type(x).__name__ for x in c]}
        else:
            shape={"role":m.get("role"),"content_type":type(c).__name__}
        if isinstance(m.get("tool_calls"),list):
            shape["tool_calls"]=len(m["tool_calls"])
        msg_shapes.append(shape)
    logging.getLogger("uvicorn.error").info(
        "chat_request_shape model=%s stream=%s keys=%s tool_count=%d tool_choice=%s stream_options=%s messages=%s",
        model,body.get("stream") is True,sorted(body.keys()),len(tools),
        body.get("tool_choice"),body.get("stream_options"),msg_shapes)
    cid="chatcmpl-"+uuid.uuid4().hex
    created=int(time.time())
    def base(kind):
        return {"id":cid,"object":kind,"created":created,"model":model}

    explicit_account=(request.headers.get("x-acp-account") or "").strip() or None
    try:
        first_event=await execute_with_failover(
            st,reused,messages,tools,active_tools,system_prompt,model,effort,mode,
            explicit_account=explicit_account,
        )
    except Exception as e:
        if isinstance(e,HTTPException):raise
        return JSONResponse(status_code=503,content={"error":error_payload(e)},headers=response_headers(st,reused))

    if body.get("stream") is not True:
        result=await collect_until_boundary(st,first_event=first_event)
        finalize_request_state(st,hashes)
        if result["boundary"]=="error":
            return JSONResponse(status_code=503,content={"error":result["error"]},headers=response_headers(st,reused))
        if result["boundary"]=="tool_calls":
            msg={"role":"assistant","content":result["content"] or None,"tool_calls":result["tool_calls"]}
            if result["reasoning"]:msg["reasoning_content"]=result["reasoning"]
            out={**base("chat.completion"),"choices":[{"index":0,"message":msg,"finish_reason":"tool_calls"}]}
            return JSONResponse(content=out,headers=response_headers(st,reused))
        msg={"role":"assistant","content":result["content"]}
        if result["reasoning"]:msg["reasoning_content"]=result["reasoning"]
        out={**base("chat.completion"),"choices":[{"index":0,"message":msg,"finish_reason":result["finish_reason"]}]}
        if result.get("usage"):out["usage"]=result["usage"]
        st.turn_task=None
        st.pending.clear()
        return JSONResponse(content=out,headers=response_headers(st,reused))

    async def stream():
        q=asyncio.Queue()
        async def emit(kind,data):await q.put((kind,data))
        collector=asyncio.create_task(collect_until_boundary(st,stream_emit=emit,first_event=first_event))
        try:
            yield "data: "+json.dumps({**base("chat.completion.chunk"),"choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":None}]})+"\n\n"
            while True:
                if collector.done() and q.empty():
                    break
                try:kind,data=await asyncio.wait_for(q.get(),timeout=8)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                if kind=="delta":
                    yield "data: "+json.dumps({**base("chat.completion.chunk"),"choices":[{"index":0,"delta":data,"finish_reason":None}]},ensure_ascii=False)+"\n\n"
            result=await collector
            finalize_request_state(st,hashes)
            if result["boundary"]=="tool_calls":
                names=[c.get("function",{}).get("name") for c in result["tool_calls"]]
                logging.getLogger("uvicorn.error").info(
                    "chat_stream_boundary session=%s boundary=tool_calls count=%d tools=%s",
                    st.key,len(result["tool_calls"]),names)
                # Match OpenAI Chat Completions streaming semantics: tool-call
                # deltas arrive while finish_reason is null; the terminal
                # finish_reason=tool_calls is a separate empty-delta chunk.
                delta={"tool_calls":[{"index":i,**call} for i,call in enumerate(result["tool_calls"])]}
                frame={**base("chat.completion.chunk"),"choices":[{"index":0,"delta":delta,"finish_reason":None}]}
                yield "data: "+json.dumps(frame,ensure_ascii=False)+"\n\n"
                terminal={**base("chat.completion.chunk"),"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}
                yield "data: "+json.dumps(terminal,ensure_ascii=False)+"\n\n"
            elif result["boundary"]=="finish":
                logging.getLogger("uvicorn.error").info(
                    "chat_stream_boundary session=%s boundary=finish reason=%s",
                    st.key,result["finish_reason"])
                frame={**base("chat.completion.chunk"),"choices":[{"index":0,"delta":{},"finish_reason":result["finish_reason"]}]}
                yield "data: "+json.dumps(frame,ensure_ascii=False)+"\n\n"
                stream_opts=body.get("stream_options")
                include_usage=isinstance(stream_opts,dict) and stream_opts.get("include_usage") is True
                if include_usage and result.get("usage"):
                    usage_frame={**base("chat.completion.chunk"),"choices":[],"usage":result["usage"]}
                    yield "data: "+json.dumps(usage_frame,ensure_ascii=False)+"\n\n"
                st.turn_task=None
                st.pending.clear()
            else:
                yield "data: "+json.dumps({"error":result["error"]},ensure_ascii=False)+"\n\n"
            yield "data: [DONE]\n\n"
        finally:
            collector.cancel()
            await asyncio.gather(collector,return_exceptions=True)

    headers=response_headers(st,reused)
    headers.update({"X-Accel-Buffering":"no","Content-Encoding":"identity"})
    return StreamingResponse(stream(),media_type="text/event-stream",headers=headers)

@APP.on_event("startup")
async def startup():
    token=ensure_gateway_token()
    if get_agy_bin() is None and os.environ.get("AGY_AUTO_INSTALL","1")!="0":
        try:
            installed=await asyncio.to_thread(ensure_agy_installed,BIN_DIR)
            set_agy_bin(installed)
        except Exception as e:
            logging.getLogger("uvicorn.error").warning("agy_auto_install_failed err=%s",e)
    await POOL.initialize()
    port=int(os.environ.get("PORT") or os.environ.get("AGY_PORT") or "18331")
    agy_path=get_agy_bin()
    print("\n"+"="*64)
    print("  Antigravity2OpenAI Gateway Ready")
    print(f"  WebUI Dashboard : http://127.0.0.1:{port}/")
    print(f"  OpenAI Base URL : http://127.0.0.1:{port}/v1")
    print(f"  Gateway API Key : {token}")
    print(f"  Official agy CLI: {agy_path if agy_path else 'NOT INSTALLED (install via WebUI)'}")
    print(f"  Accounts Loaded : {len(POOL.accounts)}")
    print("="*64+"\n",flush=True)

@APP.on_event("shutdown")
async def shutdown():
    await POOL.shutdown()
    for st in list(sessions.values()):
        if st.agent:
            await st.agent.stop()

if __name__=="__main__":
    import uvicorn
    host=os.environ.get("HOST") or os.environ.get("AGY_HOST") or "0.0.0.0"
    port=int(os.environ.get("PORT") or os.environ.get("AGY_PORT") or "18331")
    uvicorn.run(APP,host=host,port=port)
