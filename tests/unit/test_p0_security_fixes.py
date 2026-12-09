from __future__ import annotations

import asyncio
import shutil
import socket
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from my_claude.core.app import CoreApp
from my_claude.core.auth import AuthManager, generate_token, hash_token
from my_claude.core.bus.envelope import RATE_LIMITED
from my_claude.core.permissions.manager import PermissionManager
from my_claude.core.session.manager import SessionManager
from my_claude.core.session.store import TenantSessionStore
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster
from my_claude.core.transport.socket_client import SocketClient
from my_claude.core.transport.socket_server import SocketServer
from my_claude.sandbox.runner import SandboxRunner, build_bwrap_argv
from my_claude.web.app import create_web_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# 功能：验证客户端断开连接后立即取消其挂起的权限审批，不必空等 60 秒超时（P0-1）
# 设计：Alice 登录后订阅会话并挂起一个 timeout_s=60 的审批请求，随后主动关闭 TCP 连接，断言 check_and_wait 在 2 秒内返回 False
async def test_disconnect_cancels_pending_permission_immediately(tmp_path: Path) -> None:
    tk_alice = generate_token()
    users_file = tmp_path / "users.toml"
    users_file.write_text(
        f'[[users]]\nid = "alice"\nrole = "user"\ntoken_hash = "{hash_token(tk_alice)}"\n',
        encoding="utf-8",
    )

    core = CoreApp()
    core._auth_manager = AuthManager.from_toml(users_file)
    core._broadcaster = IpcEventBroadcaster()
    core._permission_manager = PermissionManager(users_dir=tmp_path / "users", timeout_s=60.0)
    store = TenantSessionStore(tmp_path, multi_tenant=True)
    core._tenant_store = store
    core._sessions = SessionManager(
        store,
        runner_factory=MagicMock(),
        bus=core._bus,
        broadcaster=core._broadcaster,
    )

    port = _free_port()
    server = SocketServer(
        "127.0.0.1",
        port,
        core._broadcaster,
        auth_enabled=True,
        on_disconnect=core._on_client_disconnect,
    )
    core._server = server
    server.register("auth.login", core._auth_login_handler)
    server.register("session.create", core._session_create_handler)
    server.register("event.subscribe", core._subscribe_handler)
    await server.start()

    client = SocketClient("127.0.0.1", port)
    await client.connect()
    loop_task = asyncio.create_task(client.run_event_loop())

    try:
        await client.send_command("auth.login", {"token": tk_alice})
        sid = (await client.send_command("session.create", {"mode": "chat"}))["session_id"]
        await client.send_command("event.subscribe", {"topics": ["*"], "scope": f"session:{sid}"})

        async def _noop_emit(_ev: dict[str, Any]) -> None:
            pass

        wait_task = asyncio.create_task(
            core._permission_manager.check_and_wait(
                "tu-disc-1",
                "bash",
                {"command": "echo hi"},
                sid,
                _noop_emit,
                user_id="alice",
            )
        )
        await asyncio.sleep(0.05)

        # 断开客户端连接
        loop_task.cancel()
        await client.close()

        allowed, decision = await asyncio.wait_for(wait_task, timeout=2.0)
        assert allowed is False
        assert decision == "deny_once"
    finally:
        await server.stop()


# 功能：验证经由可信 myclaude-web 代理登录时，按 Caddy 覆写的 X-Real-IP 隔离限速，且伪造 XFF 或直连伪造 client_ip 均无法绕过（P0-4 / P1-1）
# 设计：分别测试 (1) 同网关不同 X-Real-IP 互不牵连，(2) 客户端不断变换 X-Forwarded-For 仍被锁，(3) 直连 TCP 伪造 client_ip 无网关密钥仍被锁
async def test_web_proxy_login_rate_limit_anti_spoof(tmp_path: Path) -> None:
    from my_claude.core.config import MyClaudeConfig
    from my_claude.core.transport.socket_client import IpcError

    tk_bob = generate_token()
    users_file = tmp_path / "users.toml"
    users_file.write_text(
        f'[[users]]\nid = "bob"\nrole = "user"\ntoken_hash = "{hash_token(tk_bob)}"\n',
        encoding="utf-8",
    )

    cfg = MyClaudeConfig()
    cfg.auth.enabled = True
    cfg.auth.trusted_gateway_secret = "gw-secret-xyz"

    core = CoreApp()
    core._config = cfg
    core._auth_manager = AuthManager.from_toml(users_file, max_failed_attempts=2, lockout_s=60.0)
    port = _free_port()
    server = SocketServer("127.0.0.1", port, auth_enabled=True)
    core._server = server
    server.register("auth.login", core._auth_login_handler)
    await server.start()

    web_app = create_web_app(
        core_host="127.0.0.1",
        core_port=port,
        allowed_origins={"http://testserver"},
        trust_proxy_headers=True,
        gateway_secret="gw-secret-xyz",
    )

    def _run_browsers() -> None:
        with TestClient(web_app) as client:
            # 攻击者不断变换伪造的 X-Forwarded-For，但真实 X-Real-IP 相同 -> 仍必须被锁死
            for idx, fake_xff in enumerate(["1.1.1.1", "2.2.2.2"]):
                with client.websocket_connect(
                    "/ws",
                    headers={
                        "origin": "http://testserver",
                        "x-real-ip": "10.0.0.10",
                        "x-forwarded-for": fake_xff,
                    },
                ) as ws_attacker:
                    ws_attacker.send_json(
                        {"id": f"f{idx}", "method": "auth.login", "params": {"token": "bad"}}
                    )
                    resp = ws_attacker.receive_json()
                    assert resp["kind"] == "error"

            with client.websocket_connect(
                "/ws",
                headers={
                    "origin": "http://testserver",
                    "x-real-ip": "10.0.0.10",
                    "x-forwarded-for": "3.3.3.3",
                },
            ) as ws_locked:
                ws_locked.send_json(
                    {"id": "f3", "method": "auth.login", "params": {"token": tk_bob}}
                )
                locked = ws_locked.receive_json()
                assert locked["kind"] == "error" and locked["code"] == RATE_LIMITED

            # 同网关后不同 X-Real-IP 的 Bob 绝不受牵连
            with client.websocket_connect(
                "/ws",
                headers={"origin": "http://testserver", "x-real-ip": "10.0.0.20"},
            ) as ws_bob:
                ws_bob.send_json({"id": "ok", "method": "auth.login", "params": {"token": tk_bob}})
                ok = ws_bob.receive_json()
                assert ok["kind"] == "response" and ok["result"]["user_id"] == "bob"

    try:
        await asyncio.to_thread(_run_browsers)

        # 直连 TCP 客户端伪造随机 client_ip（无合法 gateway_secret）仍按真实 peer_ip 触发限速
        direct = SocketClient("127.0.0.1", port)
        await direct.connect()
        loop_task = asyncio.create_task(direct.run_event_loop())
        try:
            for fake_ip in ("9.9.9.1", "9.9.9.2"):
                with pytest.raises(IpcError):
                    await direct.send_command(
                        "auth.login",
                        {"token": "bad", "client_ip": fake_ip, "gateway_secret": "wrong"},
                    )
            with pytest.raises(IpcError) as exc_direct_lock:
                await direct.send_command(
                    "auth.login",
                    {"token": tk_bob, "client_ip": "9.9.9.3", "gateway_secret": "wrong"},
                )
            assert exc_direct_lock.value.code == RATE_LIMITED
        finally:
            loop_task.cancel()
            await direct.close()
    finally:
        await server.stop()


# 功能：验证 build_bwrap_argv 正确处理 Ubuntu 24.04 usrmerge 软链接（--symlink 而非 --ro-bind）（P0-3）
# 设计：显式传入 existing_ro_paths=("/usr",) 与 symlink_paths={"/bin": "usr/bin"}，断言输出合法 --symlink 参数
def test_build_bwrap_argv_supports_usrmerge_symlinks(tmp_path: Path) -> None:
    ws = tmp_path / "ws" / "alice"
    ws.mkdir(parents=True)
    argv = build_bwrap_argv(
        ws,
        "id",
        existing_ro_paths=("/usr",),
        symlink_paths={"/bin": "usr/bin", "/lib": "usr/lib"},
    )
    assert "--ro-bind" in argv
    assert "--symlink" in argv
    idx = argv.index("--symlink")
    assert argv[idx : idx + 3] == ["--symlink", "usr/bin", "/bin"]


# 功能：在安装有真实 bubblewrap 的 Linux 环境执行 5 项硬隔离 E2E 验收（Windows 上自动跳过）（P0-3）
# 设计：依次验证 /etc/passwd 不可读、/proc/1/environ 无 API Key 与 MYCLAUDE_SANDBOX_TOKEN、跨用户目录不可读、断网拦截、子进程超时强杀
@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires Linux bubblewrap (bwrap)")
async def test_real_linux_bwrap_five_isolation_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-must-not-leak")
    monkeypatch.setenv("MYCLAUDE_SANDBOX_TOKEN", "sb-tok-must-not-leak")
    ws_root = tmp_path / "workspaces"
    (ws_root / "bob").mkdir(parents=True)
    (ws_root / "bob" / "secret.txt").write_text("bob-only", encoding="utf-8")

    runner = SandboxRunner(ws_root, allow_network=False, require_bwrap=True)

    r_passwd = await runner.run("alice", "cat /etc/passwd", timeout=5)
    assert r_passwd.is_error

    r_env = await runner.run("alice", "cat /proc/1/environ", timeout=5)
    assert "sk-ant-must-not-leak" not in r_env.content
    assert "sb-tok-must-not-leak" not in r_env.content

    r_bob = await runner.run("alice", f"cat {ws_root / 'bob' / 'secret.txt'}", timeout=5)
    assert r_bob.is_error and "bob-only" not in r_bob.content

    r_net = await runner.run(
        "alice",
        'python3 -c "import socket; socket.create_connection((\'1.1.1.1\', 443), timeout=2)"',
        timeout=5,
    )
    assert r_net.is_error

    r_timeout = await runner.run("alice", "sleep 5 & wait", timeout=1)
    assert r_timeout.is_error and r_timeout.error_type == "timeout"

    r_ws = await runner.run("alice", "echo hello-bwrap > ok.txt && cat ok.txt", timeout=5)
    assert not r_ws.is_error and "hello-bwrap" in r_ws.content


# 功能：验证配置 repr 隐藏敏感密钥，且多租户模式下 sandbox.mode=local 默认 fail-closed 拒绝启动
# 设计：分别校验 str/repr 不含 token/gateway_secret，以及 _build_bash_executor 在多租户 local 模式下抛出 SystemExit
def test_config_repr_hides_secrets_and_multitenant_local_sandbox_fails_closed() -> None:
    from my_claude.core.app import _build_bash_executor
    from my_claude.core.config import MyClaudeConfig

    cfg = MyClaudeConfig()
    cfg.sandbox.token = "sb-super-secret-value"
    cfg.auth.trusted_gateway_secret = "gw-super-secret-value"

    rendered = f"{cfg} {cfg!r}"
    assert "sb-super-secret-value" not in rendered
    assert "gw-super-secret-value" not in rendered

    # 多租户开启且 sandbox.mode=local 必须 fail-closed
    with pytest.raises(SystemExit):
        _build_bash_executor(cfg, multi_tenant=True)

    # 单机模式或显式关闭 bash（disabled）正常放行
    assert _build_bash_executor(cfg, multi_tenant=False) is None
    cfg.sandbox.mode = "disabled"
    assert _build_bash_executor(cfg, multi_tenant=True) is not None


# 功能：验证 cli/commands/core.py 的 PID 路径遵循 config.data_path（兼容 TOML 与环境变量），且多租户默认禁用 stdio MCP
# 设计：通过自定义 config.toml 设置 data_dir，断言 _pid_file(cfg) 指向该目录且 allow_stdio_in_multitenant 默认为 False
def test_pid_file_follows_data_dir_and_multitenant_stdio_mcp_disabled_by_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from my_claude.cli.commands.core import _pid_file
    from my_claude.core.config import get_config

    custom_dir = tmp_path / "toml_data"
    cfg_toml = tmp_path / "custom.toml"
    cfg_toml.write_text(f'[core]\ndata_dir = "{custom_dir.as_posix()}"\n', encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MYCLAUDE_DATA_DIR", raising=False)
    monkeypatch.setenv("MYCLAUDE_CONFIG", str(cfg_toml))
    monkeypatch.delenv("MYCLAUDE_MCP_ALLOW_STDIO_IN_MULTITENANT", raising=False)

    cfg = get_config()
    assert _pid_file(cfg) == (custom_dir / "myclaude-core.pid")
    assert cfg.mcp.allow_stdio_in_multitenant is False

    monkeypatch.setenv("MYCLAUDE_MCP_ALLOW_STDIO_IN_MULTITENANT", "true")
    cfg2 = get_config()
    assert cfg2.mcp.allow_stdio_in_multitenant is True

