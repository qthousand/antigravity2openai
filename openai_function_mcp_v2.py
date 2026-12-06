"""Dynamic per-session MCP adapter for OpenAI client-owned functions.

The Antigravity model calls these tools through MCP. Execution belongs to the
OpenAI client, so each MCP call is written to an IPC request file and waits for
the gateway to write the matching response file after the client sends role=tool.
"""
import argparse
import asyncio
import copy
import json
import os
import time
import uuid
from pathlib import Path

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp import types

parser=argparse.ArgumentParser()
parser.add_argument("--spec",required=True)
parser.add_argument("--ipc",required=True)
args=parser.parse_args()
spec_path=Path(args.spec)
ipc=Path(args.ipc)
req_dir=ipc/"requests"
res_dir=ipc/"responses"
req_dir.mkdir(parents=True,exist_ok=True)
res_dir.mkdir(parents=True,exist_ok=True)

def safe_chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def load_tools():
    data=json.loads(spec_path.read_text(encoding="utf-8"))
    return data.get("tools",[])

def client_expects_tool_summary(tool):
    params=tool.get("parameters") or {}
    props=params.get("properties") or {}
    required=params.get("required") or []
    return "toolSummary" in props or "toolSummary" in required

def schema_for_antigravity(tool):
    """Avoid collision with Antigravity's reserved/injected toolSummary field.

    Antigravity appends its own toolSummary property and required entry while
    building the internal toolbox. If the client schema already declares it,
    Google's Draft 2020-12 validator sees duplicate required items and rejects
    the whole toolbox. Hide only that reserved field from MCP advertisement;
    preserve the original spec on disk so the gateway can return it to clients
    that actually require toolSummary.
    """
    schema=copy.deepcopy(tool.get("parameters") or {"type":"object","properties":{}})
    props=schema.get("properties")
    if isinstance(props,dict):
        props.pop("toolSummary",None)
    req=schema.get("required")
    if isinstance(req,list):
        schema["required"]=[x for x in req if x!="toolSummary"]
        if not schema["required"]:
            schema.pop("required",None)
    return schema

srv=Server("openai-client-functions")

@srv.list_tools()
async def list_tools():
    return [
        types.Tool(
            name=x["name"],
            description=x.get("description") or "",
            inputSchema=schema_for_antigravity(x),
        )
        for x in load_tools()
    ]

@srv.call_tool(validate_input=False)
async def call_tool(name,arguments):
    arguments=dict(arguments or {})
    # Antigravity injects toolSummary for every MCP tool. Preserve it only when
    # the original OpenAI client function explicitly declared that field.
    original=next((x for x in load_tools() if x.get("name")==name),None)
    if not original or not client_expects_tool_summary(original):
        arguments.pop("toolSummary",None)
    invocation=uuid.uuid4().hex
    request_path=req_dir/(invocation+".json")
    response_path=res_dir/(invocation+".json")
    payload={"invocation_id":invocation,"name":name,"arguments":arguments or {},"created":time.time()}
    tmp=request_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload,ensure_ascii=False),encoding="utf-8")
    safe_chmod(tmp,0o600)
    os.replace(tmp,request_path)
    # Wait for the OpenAI client to execute the function and return role=tool.
    # A long timeout is deliberate: the gateway owns session expiry/cancellation.
    for _ in range(36000):
        if response_path.exists():
            data=json.loads(response_path.read_text(encoding="utf-8"))
            text=data.get("content","")
            try:
                request_path.unlink(missing_ok=True)
                response_path.unlink(missing_ok=True)
            except OSError:
                pass
            return [types.TextContent(type="text",text=str(text))]
        await asyncio.sleep(0.1)
    return [types.TextContent(type="text",text="Tool result timeout")]

async def main():
    async with stdio_server() as (read_stream,write_stream):
        await srv.run(read_stream,write_stream,srv.create_initialization_options())

asyncio.run(main())
