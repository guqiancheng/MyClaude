# MyClaude

**多租户容器化 AI Agent 平台** —— 支持浏览器零安装 Web 工作台与终端 TUI 双端接入，内置会话级事件路由隔离、异常重启会话自愈、独立 `bubblewrap` OS 级命令沙箱、并发限流与按人 Token 审计，开箱即用 Docker Compose 一键部署。

---

## 系统架构

```mermaid
flowchart LR
    subgraph Clients["接入端"]
        WebUI["浏览器 Web 工作台 (零安装 / 纯 DOM 防 XSS)"]
        TUI["终端客户端 (myclaude-tui / myclaude CLI)"]
    end

    subgraph Compose["Docker Compose 私有网络 (myclaude_net)"]
        Caddy["Caddy 反向代理 (唯一公网入口 80/443 · 自动 HTTPS · X-Real-IP)"]
        Web["myclaude-web (FastAPI + WS 网关 · Origin 校验 · 每连接独立 SocketClient)"]
        Core["myclaude-core (多租户主控 · JSON-RPC 2.0 NDJSON · 7437 仅内网)"]
        Sandbox["myclaude-sandbox (独立命令沙箱 · 无 API Key · 无 /data · bubblewrap)"]
    end

    subgraph Storage["持久化存储与上游"]
        Data["/data/myclaude (租户会话 / 按人策略 / 用量审计)"]
        WS["/workspaces (每用户独立工作区)"]
        LLM["Anthropic API / 兼容模型网关 (MYCLAUDE_LLM_BASE_URL)"]
    end

    WebUI -->|"HTTPS / WSS"| Caddy
    Caddy -->|"X-Real-IP + WSS"| Web
    Web -->|"auth.login + gateway_secret"| Core
    TUI -->|"JSON-RPC 2.0"| Core
    Core --> Data
    Core --> WS
    Core -->|"POST /exec + X-Sandbox-Token"| Sandbox
    Sandbox -->|"bwrap --unshare-all --clearenv"| WS
    Core -->|"ConcurrencyLimiter + Prompt Caching"| LLM
```

---

## 核心工程特性

- **多租户认证与防伪造限速**
  - `users.toml` 强制存储 `sha256:` 令牌哈希（拒绝明文），支持多哈希零停机轮换与即时吊销；
  - 反代链路采用 Caddy 强制覆写 `X-Real-IP` + 内部 `MYCLAUDE_TRUSTED_GATEWAY_SECRET` 校验，防止伪造 `X-Forwarded-For` 或直连伪造 `client_ip` 绕过限速，单人触发锁死不牵连其他成员；
  - 全链路 Trace 与日志自动脱敏（`auth.login` 令牌、`sk-ant-*`、`myclaude_tk_*` 等永不落盘）。
- **会话级精准事件路由与子代理继承**
  - `IpcEventBroadcaster` 支持 `session:<id>`、`user:<id>`、`run:<id>`、`global`（仅限 `admin`）作用域，并在 `run` 启动前播种 `run_id → session_id` 映射；
  - 嵌套子代理（`spawn_agent`）自动递归继承父会话归属，双用户并发流式输出与权限审批弹窗零串台；已完成 `run` 映射按 TTL 自动回收防内存泄漏。
- **容器重启会话懒加载与崩溃自愈**
  - `TenantSessionStore` 按 `/data/myclaude/users/<uid>/sessions/<sid>/` 物理隔离，同时兼容单机遗留路径与 `migrate-legacy` 一键幂等迁移；
  - 容器升级或异常重启后自动从磁盘 `meta.json` 懒加载恢复历史会话，并为中断的 `active` 会话补记 `daemon_restarted` 失败审计事件、自动裁平未配对的 `tool_use` 尾块。
- **纵深防御执行沙箱（无 `docker.sock`）**
  - 文件工具（`read_file` / `write_file` / `list_dir`）全部通过 `resolve_in_workspace()` 校验，封死绝对路径、`..` 穿越与软链接逃逸，并透传至嵌套子代理；
  - 命令行执行下沉至独立 `myclaude-sandbox` 容器：容器内无 `ANTHROPIC_API_KEY`、不挂载 `/data/myclaude`，每次执行以净化后的白名单环境变量启动 `bubblewrap`（`--unshare-all --clearenv --die-with-parent`，兼容 Ubuntu 24.04 usrmerge），屏蔽 `/etc/passwd`、`/proc/1/environ`、跨用户工作区与默认出网；
  - 多租户模式下默认 fail-closed（禁止回落 `local` bash 及默认屏蔽 `stdio` MCP 子进程）；客户端断连即刻取消挂起审批。
- **并发限流、上下文压缩与用量审计**
  - 全局 + 单用户两级 `ConcurrencyLimiter` 仅包裹 `provider.chat`（绝不阻塞人工权限审批）；
  - 支持 Anthropic Prompt Caching、工具输出截断、手动/自动 `/compact` 摘要压缩；
  - `UsageAuditor` 按 `(user_id, session_id, model)` 加锁落盘 `usage.jsonl` 与 `permissions.jsonl`（带体积轮转）。
- **安全加固 Web 工作台 + Textual TUI**
  - FastAPI Web 网关注入严格 CSP（`script-src 'self'`）、`X-Frame-Options: DENY`、`Origin` 校验，禁止 URL 传递 Token；前端纯 `createElement` + `textContent` 渲染，零 `innerHTML` 杜绝存储型 XSS；
  - 暴露 `/healthz`（存活）与 `/readyz`（探测后台核心）双探针。

---

## 快速开始

### 方式一：Docker Compose 一键部署（推荐生产/云服务器）

```bash
git clone https://github.com/guqiancheng/MyClaude.git && cd MyClaude

# 1. 配置生产环境变量（填写 ANTHROPIC_API_KEY / MYCLAUDE_SANDBOX_TOKEN / MYCLAUDE_TRUSTED_GATEWAY_SECRET）
cp deploy/.env.prod.example .env
chmod 600 .env

# 2. 生成管理员/成员访问令牌并写入 deploy/users.toml
cp deploy/users.toml.example deploy/users.toml
chmod 600 deploy/users.toml
python3 scripts/myclaude_admin.py issue-token --user alice --role admin

# 3. 构建并启动四容器（caddy + myclaude-web + myclaude-core + myclaude-sandbox）
docker compose up -d --build
docker compose ps
```

完整阿里云 Ubuntu 24.04 ECS 部署与安全自检步骤见 **[deploy/DEPLOY_ALIYUN.md](./deploy/DEPLOY_ALIYUN.md)**。

### 方式二：本地开发与体验

环境要求：Python `3.12.x` + [uv](https://docs.astral.sh/uv/)（≥ 0.4）。

```bash
uv sync
cp .env.example .env           # 填入 ANTHROPIC_API_KEY（或同时配置 MYCLAUDE_LLM_BASE_URL）

# 启动核心守护进程
uv run myclaude-core

# 另一终端启动 TUI 或 Web 工作台
uv run myclaude-tui            # 终端 TUI
uv run myclaude-web            # 浏览器访问 http://127.0.0.1:8080
uv run myclaude ping           # 验证连通性
```

---

## 项目结构

```text
src/my_claude/
├── core/
│   ├── app.py                # 守护进程装配、RPC 路由、鉴权与断连清理
│   ├── auth.py               # SHA-256 令牌哈希、轮换/吊销、失败限速
│   ├── config.py             # 四级配置优先链与数据目录统一派生
│   ├── limits.py             # 全局/单用户 LLM 并发闸门
│   ├── audit.py              # 按人 Token 消耗与权限审批审计
│   ├── loop.py / runner.py   # plan→act→observe 循环与依赖组装
│   ├── bus/                  # Pydantic v2 判别联合协议模型
│   ├── transport/            # NDJSON SocketServer 与作用域事件广播器
│   ├── session/              # TenantSessionStore 与崩溃恢复会话管理
│   ├── permissions/          # 6 层权限评估与按人持久化策略
│   ├── compact/              # Token 预算截断与摘要压缩
│   ├── tools/                # 内置工具与工作区边界/白名单环境工具
│   ├── subagent/ / skills/ / mcp/ / memory/ / task/ / trace/
├── sandbox/                  # 独立 myclaude-sandbox 服务与 bwrap 执行器
├── web/                      # FastAPI + WebSocket 网关与纯 DOM 前端
├── tui/                      # Textual 终端工作台
└── cli/                      # 轻量命令行工具
```

---

## 质量保障与文档

```bash
uv run ruff check src tests scripts                # Lint 检查
uv run mypy src                                    # 严格静态类型检查（strict=true）
uv run python scripts/gen_protocol_doc.py --check  # IPC 协议文档同源校验
uv run pytest tests/unit tests/integration -m "not integration" -v
```

- **[RUNBOOK.md](./RUNBOOK.md)** — 本地配置、开发命令与排障手册
- **[WIRE_PROTOCOL.md](./WIRE_PROTOCOL.md)** — JSON-RPC 2.0 NDJSON 协议规范（代码自动生成）
- **[deploy/DEPLOY_ALIYUN.md](./deploy/DEPLOY_ALIYUN.md)** — 阿里云 ECS 容器化生产部署与安全验收手册
