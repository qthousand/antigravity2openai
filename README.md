# Antigravity ACP Helper

A lightweight, experimental helper and WebUI for quick ACP (Agent Client Protocol) setup, credential onboarding, and local session management.

一个轻量级的 ACP（Agent Client Protocol）快速接入与本地管理辅助工具，提供简单的网页引导以便快速完成环境准备、授权登录与基础用量查看。

[English](#english) | [简体中文](#简体中文)

---

<a name="english"></a>
## English

> [!WARNING]
> **Disclaimer & Usage Notice**
> - **Experimental & As-Is**: This repository is a personal experimental utility shared as-is. Active maintenance is not planned, and **there is no guarantee that it will work across all operating systems, network environments, or future CLI versions**.
> - **Account Safety**: **Please avoid using your primary or important Google accounts.** Test only with secondary/disposable accounts at your own discretion and risk.

### Overview

This tool provides a simple way to spin up an ACP runtime with a built-in local WebUI:

- Automatically checks for (or downloads) the `agy` CLI binary if not already present on the machine.
- Provides a browser-based panel to complete interactive login (`agy acp --login`), read existing local credentials, or import token files.
- Displays basic quota status (`agy usage`) and handles simple multi-profile rotation when remaining quota drops below a low threshold (5%).

### Quick Start

#### Windows
1. Install Python 3.10+ (ensure **Add Python to PATH** is checked).
2. Double-click **`start.bat`**, then open `http://127.0.0.1:18331`.

#### Linux / macOS
```bash
./start.sh
# Optional custom port:
./start.sh --port 18331
```

#### Docker Compose
```bash
docker compose up -d
docker compose logs -f
```
*(When accessing the WebUI from a non-local address, enter the generated access token printed in the startup logs.)*

### Basic Configuration (Optional Environment Variables)

| Variable | Default | Description |
|---|---|---|
| `PORT` | `18331` | Listen port |
| `HOST` | `0.0.0.0` | Bind address |
| `AGY_DATA_DIR` | `./data` | Local runtime storage directory |
| `AGY_BIN` | *(auto)* | Custom path to `agy` executable |
| `AGY_AUTO_INSTALL` | `1` | Set `0` to skip automatic CLI download |

---

<a name="简体中文"></a>
## 简体中文

> [!WARNING]
> **使用前须知与免责声明**
> - **实验性质 · 不保证可用性**：本项目仅为个人随手整理的实验性辅助脚本，后续不计划频繁维护，**不保证在任何系统、网络环境或后续版本下都能正常运行**。
> - **账号风险提示**：**强烈建议不要使用主力账号（大号）或重要账号接入使用**，请仅用闲置测试号自行体验，相关环境兼容性与账号风险需自行评估承担。

### 简介

本项目旨在提供一种比较省事的 ACP 本地快速接入途径，打开网页即可完成基础配置：

- 若本地未安装对应命令行工具，启动时可自动拉取对应平台的 `agy` CLI。
- 内置简易管理面板（WebUI），支持直接在网页端生成授权链接完成登录（无需桌面环境）、扫描导入本机已有凭证或粘贴凭证文件。
- 支持查看基础剩余额度百分比，并在多账号场景下对低余量（如低于 5%）或异常状态做简单的自动轮换。

### 快速启动

#### Windows
1. 安装 Python 3.10+（安装时勾选 **Add Python to PATH**）。
2. 双击运行 **`start.bat`**，浏览器会自动打开 `http://127.0.0.1:18331`，按页面提示操作即可。

#### Linux / macOS
```bash
./start.sh
# 如需指定端口：
./start.sh --port 18331
```

#### Docker Compose
```bash
docker compose up -d
docker compose logs -f
```
*（若在远程服务器部署并通过外部地址访问面板，请使用启动日志中输出的访问密钥解锁页面。）*

### 可选环境变量

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `PORT` | `18331` | 监听端口 |
| `HOST` | `0.0.0.0` | 监听地址 |
| `AGY_DATA_DIR` | `./data` | 本地运行数据目录 |
| `AGY_BIN` | *(自动检测)* | 手动指定 `agy` 可执行文件路径 |
| `AGY_AUTO_INSTALL` | `1` | 设为 `0` 可关闭启动时自动下载 CLI |

---

## License

[MIT License](LICENSE)
