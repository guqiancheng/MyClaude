# MyClaude 阿里云服务器部署手册（多租户容器化生产版）

本手册对应 `docker-compose.yml` 中的四服务架构：
- `caddy`：唯一公网入口（`80`/`443`），自动 HTTPS + WebSocket 长连接保活
- `myclaude-web`：浏览器安全网关（CSP / 零 `innerHTML` / Origin 校验 / 每用户独立连接 / `/readyz`）
- `myclaude-core`：多租户主控守护进程（`7437` 仅内网可见，鉴权、并发限流、会话恢复、Token 记账）
- `myclaude-sandbox`：独立命令沙箱容器（**无 `ANTHROPIC_API_KEY`、不挂 `/data/myclaude`、不挂 `docker.sock`**，用 `bubblewrap` 隔离每用户工作区）

---

## 1. 阿里云 ECS 购买与安全组配置

1. **规格建议**：**4C 8G（经济型 e / 通用算力型 u1）**，Ubuntu 24.04 LTS 64 位，系统盘 40G ESSD + 数据盘 50G ESSD，公网带宽按流量计费（峰值 5~10 Mbps）。
2. **地域建议**：
   - 使用官方 Anthropic / 海外中转 → 选 **中国香港 / 新加坡**（免 ICP 备案，直连顺畅）。
   - 使用国内 Anthropic 兼容网关（百炼 / DeepSeek / 企业网关）→ 选 **杭州 / 上海 / 北京**，并在 `.env` 中配置 `MYCLAUDE_LLM_BASE_URL` 与 `UV_INDEX_URL`。
3. **安全组入方向规则（最小权限）**：
   - `443/TCP`、`80/TCP`：放行公司办公网固定出口 IP（无域名临时用公网 IP 时**务必**仅放行公司 IP！）或 `0.0.0.0/0`（有域名 + HTTPS + 强 Token）。
   - `22/TCP`：仅放行管理员 IP（或关闭 22 改用阿里云 Workbench）。
   - **严禁放行 `7437`、`7438`、`8080` 到公网！**（注意：`myclaude-web` 开启 `MYCLAUDE_WEB_TRUST_PROXY_HEADERS=true` 依赖「仅允许 `caddy` 通过内网访问 `myclaude-web:8080`」的前提，若将来把 `8080` 直接暴露到宿主机，必须将该开关设为 `false`，否则客户端可伪造 `X-Real-IP`。）
4. **开启自动快照**：在阿里云控制台为云盘绑定每日凌晨自动快照（保留 7 天）。

---

## 2. 服务器安装 Docker（Ubuntu 24.04）

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
# 重新登录后验证
docker --version && docker compose version
```

---

## 3. 初始化密钥与部门成员账号

```bash
git clone <你的仓库地址> MyClaude && cd MyClaude
git checkout stage/s8

# 1. 创建生产环境变量并收紧权限
cp deploy/.env.prod.example .env
chmod 600 .env
# 生成沙箱内部共享密钥，填入 .env 的 MYCLAUDE_SANDBOX_TOKEN
openssl rand -hex 32
# 编辑 .env：填写 ANTHROPIC_API_KEY、MYCLAUDE_LLM_BASE_URL（按需）、MYCLAUDE_SANDBOX_TOKEN、MYCLAUDE_SITE_ADDRESS

# 2. 创建成员凭证文件（严禁明文存 Token）
cp deploy/users.toml.example deploy/users.toml
chmod 600 deploy/users.toml
```

使用内置工具为每位同事签发 Token（可先在本机或容器内运行）：

```bash
python3 scripts/myclaude_admin.py issue-token --user zhangsan --role user
```

将输出的 `[[users]]` 哈希片段粘贴进 `deploy/users.toml`，原始 `TOKEN=...` 通过私密渠道发给对应同事。

---

## 4. 一键构建并启动服务

```bash
docker compose up -d --build
docker compose ps
```

预期 4 个容器全部处于 `Up (healthy)`（`caddy` 为 `Up`）。

### 上线安全自检（必做）

```bash
# 1. 检查 Web 就绪探针（连带验证 myclaude-core 存活）
docker compose exec myclaude-web python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/readyz').read().decode())"

# 2. 检查沙箱容器是否启用了 bubblewrap 且看不到 API Key
docker compose exec myclaude-sandbox env | grep -i ANTHROPIC || echo "OK: no API key in sandbox"
docker compose exec myclaude-sandbox python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:7438/healthz').read().decode())"

# 3. 实测真实 Linux bubblewrap 五项隔离（在目标机执行，必须全绿）
docker compose exec myclaude-sandbox python -c "
import asyncio, pathlib
from my_claude.sandbox.runner import SandboxRunner
async def check():
    r = SandboxRunner(pathlib.Path('/workspaces'), allow_network=False, require_bwrap=True)
    for name, cmd in [
        ('etc_passwd', 'cat /etc/passwd'),
        ('proc_env', 'cat /proc/1/environ'),
        ('cross_user', 'cat /workspaces/bob/secret.txt'),
        ('network', 'python3 -c \"import urllib.request; urllib.request.urlopen(\\\"https://1.1.1.1\\\", timeout=2)\"'),
    ]:
        res = await r.run('alice', cmd, timeout=5)
        print(name, 'is_error=', res.is_error, res.content[:80])
asyncio.run(check())
"
```

> **关于 Web 刷新与流式续传说明**：当前页面刷新恢复历史会话以 `session.get_history` 磁盘持久化结果为准；若刷新恰好发生在模型输出中途，实时事件流可能存在短暂缺口或少量重复，待该轮结束后历史记录会完全对齐。

---

## 5. 日常运维：查账、吊销成员、更新与备份演练

- **查看部门 Token 消耗账单**：
  ```bash
  docker compose exec myclaude-core python /app/.venv/bin/python -c "from pathlib import Path; import runpy" 2>/dev/null || \
  docker compose cp scripts/myclaude_admin.py myclaude-core:/tmp/myclaude_admin.py && \
  docker compose exec myclaude-core python /tmp/myclaude_admin.py usage-report --audit-dir /data/myclaude/audit
  ```
- **轮换或吊销离职成员**：编辑 `deploy/users.toml`（改 `revoked = true` 或增删 `token_hashes`）后执行 `docker compose restart myclaude-core`（重启后其他在线成员刷新页面会话自动从磁盘懒加载恢复）。
- **无痛升级发版**：
  ```bash
  git pull
  docker compose up -d --build
  ```
- **数据备份与恢复演练**：
  ```bash
  docker run --rm -v myclaude_myclaude_data:/data -v $(pwd):/backup alpine \
    tar czf /backup/myclaude_data_$(date +%F).tar.gz -C /data .
  ```
