from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from my_claude.core.auth import (
    LOCAL_ADMIN,
    AuthManager,
    generate_token,
    hash_token,
)
from my_claude.core.bus.commands import AuthLoginCommand, AuthLoginResult
from my_claude.core.bus.envelope import RATE_LIMITED, UNAUTHORIZED, HandlerError
from my_claude.core.config import get_config
from my_claude.core.llm.provider import AnthropicProvider
from my_claude.core.trace.writer import TraceWriter
from my_claude.core.transport.socket_client import IpcError, SocketClient
from my_claude.core.transport.socket_server import (
    SocketServer,
    get_connection_user,
    get_connection_writer,
    redact_command_params,
    redact_payload,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# 功能：验证 MYCLAUDE_DATA_DIR 自动派生日志、trace、会话、策略与用户目录，且显式覆盖优先生效
# 设计：在临时目录设置 MYCLAUDE_DATA_DIR 并对比未覆盖与显式覆盖 MYCLAUDE_LOG_FILE 两种情况，确保容器内无 ~/.myclaude 残留
def test_data_dir_derives_all_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_root = tmp_path / "myclaude_data"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MYCLAUDE_DATA_DIR", str(data_root))
    for key in ("MYCLAUDE_LOG_FILE", "MYCLAUDE_TRACE_FILE", "MYCLAUDE_CONFIG", "MYCLAUDE_WORKSPACES_DIR"):
        monkeypatch.delenv(key, raising=False)

    cfg = get_config()
    assert cfg.data_path == data_root
    assert cfg.logging.file == str(data_root / "logs" / "core.log")
    assert cfg.trace.file == str(data_root / "traces" / "daemon.jsonl")
    assert cfg.sessions_path == data_root / "sessions"
    assert cfg.users_path == data_root / "users"
    assert cfg.policy_path == data_root / "policy.toml"
    assert cfg.context_path == data_root / "context.md"
    assert cfg.audit_path == data_root / "audit"
    assert cfg.workspaces_path == data_root / "workspaces"

    # 显式清空 MYCLAUDE_LOG_FILE（容器 stdout 模式）应覆盖派生路径
    monkeypatch.setenv("MYCLAUDE_LOG_FILE", "")
    cfg_stdout = get_config()
    assert cfg_stdout.logging.file == ""


# 功能：验证 AnthropicProvider 显式 base_url 优先于环境变量，未设置时兼容环境变量回退
# 设计：mock anthropic.AsyncAnthropic 构造函数，断言传入参数，避免真实网络请求
def test_provider_base_url_priority(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://env.gateway.example")

    with patch("my_claude.core.llm.provider.anthropic.AsyncAnthropic") as mock_cls:
        AnthropicProvider("claude-sonnet-4-6", base_url="https://explicit.gateway.example")
        mock_cls.assert_called_once_with(
            api_key="sk-ant-test-key",
            base_url="https://explicit.gateway.example",
        )

    with patch("my_claude.core.llm.provider.anthropic.AsyncAnthropic") as mock_cls:
        AnthropicProvider("claude-sonnet-4-6", base_url=None)
        mock_cls.assert_called_once_with(
            api_key="sk-ant-test-key",
            base_url="https://env.gateway.example",
        )

    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    with patch("my_claude.core.llm.provider.anthropic.AsyncAnthropic") as mock_cls:
        AnthropicProvider("claude-sonnet-4-6", base_url=None)
        mock_cls.assert_called_once_with(api_key="sk-ant-test-key")


# 功能：验证 AuthManager 支持 SHA-256 校验、令牌轮换多哈希、吊销用户与失败次数限速
# 设计：构造包含 admin、轮换双哈希用户与已吊销用户的 users.toml，逐一覆盖成功、轮换、吊销和连续失败触发 RATE_LIMITED
def test_auth_manager_hash_rotation_revocation_and_rate_limit(tmp_path: Path) -> None:
    alice_tk1 = generate_token()
    alice_tk2 = generate_token()
    bob_tk = generate_token()
    users_file = tmp_path / "users.toml"
    users_file.write_text(
        "\n".join(
            [
                "[[users]]",
                'id = "alice"',
                'role = "admin"',
                f'token_hashes = ["{hash_token(alice_tk1)}", "{hash_token(alice_tk2)}"]',
                "",
                "[[users]]",
                'id = "bob"',
                'role = "user"',
                f'token_hash = "{hash_token(bob_tk)}"',
                "revoked = true",
                "",
            ]
        ),
        encoding="utf-8",
    )

    mgr = AuthManager.from_toml(users_file, max_failed_attempts=2, lockout_s=60.0)
    assert mgr.active_user_count() == 1

    id1 = mgr.authenticate(alice_tk1, client_key="10.0.0.1")
    assert id1.user_id == "alice" and id1.is_admin
    id2 = mgr.authenticate(alice_tk2, client_key="10.0.0.1")
    assert id2.user_id == "alice"

    # 已吊销用户即使令牌正确也必须被拒绝
    with pytest.raises(HandlerError) as exc_bob:
        mgr.authenticate(bob_tk, client_key="10.0.0.2")
    assert exc_bob.value.code == UNAUTHORIZED

    # 连续两次失败后第三次触发限流
    with pytest.raises(HandlerError) as exc_fail2:
        mgr.authenticate("wrong-token", client_key="10.0.0.2")
    assert exc_fail2.value.code == UNAUTHORIZED

    with pytest.raises(HandlerError) as exc_locked:
        mgr.authenticate(alice_tk1, client_key="10.0.0.2")
    assert exc_locked.value.code == RATE_LIMITED


# 功能：验证 AuthManager 拒绝 users.toml 中存放明文令牌（必须为 sha256: 哈希）
# 设计：写入明文 token_hash，断言 from_toml 快速失败抛 SystemExit，杜绝明文凭据上线
def test_auth_manager_rejects_plaintext_token(tmp_path: Path) -> None:
    users_file = tmp_path / "users.toml"
    users_file.write_text(
        '[[users]]\nid = "alice"\ntoken_hash = "plain-secret-token"\n',
        encoding="utf-8",
    )
    with pytest.raises(SystemExit):
        AuthManager.from_toml(users_file)


# 功能：验证脱敏函数能够抹除 auth.login 令牌、嵌套敏感键名及命令行参数中的密钥模式
# 设计：同时覆盖 auth.login、bash 命令内联环境变量与 sk-ant/myclaude_tk 令牌字符串，确保无明文泄露
def test_redaction_strips_tokens_and_secret_patterns() -> None:
    login_safe = redact_command_params("auth.login", {"token": "myclaude_tk_deadbeef"})
    assert login_safe == {"token": "[REDACTED]"}

    bash_safe = redact_command_params(
        "tool.call",
        {
            "command": "ANTHROPIC_API_KEY=sk-ant-secret123 curl -H 'Authorization: myclaude_tk_abcd'",
            "nested": {"api_key": "raw-key", "ok": "hello"},
        },
    )
    assert "sk-ant-secret123" not in str(bash_safe)
    assert "myclaude_tk_abcd" not in str(bash_safe)
    assert "raw-key" not in str(bash_safe)
    assert bash_safe["nested"]["ok"] == "hello"

    assert redact_payload({"password": "123"}) == {"password": "[REDACTED]"}


# 功能：验证 SocketServer 开启鉴权后阻断未登录业务请求，登录成功绑定身份，且 trace 绝不落盘明文令牌
# 设计：启真实 TCP SocketServer + TraceWriter，先验证未认证调用报 -32001，再登录调用业务接口，最后全文扫描 trace 文件
async def test_socket_server_auth_enforcement_and_trace_redaction(tmp_path: Path) -> None:
    secret_token = generate_token()
    users_file = tmp_path / "users.toml"
    users_file.write_text(
        f'[[users]]\nid = "alice"\nrole = "user"\ntoken_hash = "{hash_token(secret_token)}"\n',
        encoding="utf-8",
    )
    auth_mgr = AuthManager.from_toml(users_file)

    trace_path = tmp_path / "trace.jsonl"
    trace = TraceWriter(trace_path)
    await trace.start()

    port = _free_port()
    server = SocketServer("127.0.0.1", port, trace=trace, auth_enabled=True)

    async def _ping(_params: dict[str, Any]) -> dict[str, Any]:
        return {"pong": True}

    async def _login(params: dict[str, Any]) -> AuthLoginResult:
        cmd = AuthLoginCommand.model_validate(params)
        identity = auth_mgr.authenticate(cmd.token, client_key="test")
        server.set_connection_user(get_connection_writer(), identity)
        return AuthLoginResult(user_id=identity.user_id, role=identity.role)

    async def _whoami(_params: dict[str, Any]) -> dict[str, Any]:
        u = get_connection_user()
        return {"user_id": u.user_id, "role": u.role}

    server.register("core.ping", _ping)
    server.register("auth.login", _login)
    server.register("test.whoami", _whoami)
    await server.start()

    client = SocketClient("127.0.0.1", port)
    await client.connect()
    loop_task = asyncio.create_task(client.run_event_loop())
    try:
        # 未登录时 core.ping 允许放行
        pong = await client.send_command("core.ping", {"client": "test"})
        assert pong == {"pong": True}

        # 未登录调用受保护方法必须返回 UNAUTHORIZED
        with pytest.raises(IpcError) as exc_unauth:
            await client.send_command("test.whoami", {})
        assert exc_unauth.value.code == UNAUTHORIZED

        # 登录成功后绑定 alice 身份
        login_res = await client.send_command("auth.login", {"token": secret_token})
        assert login_res["user_id"] == "alice"
        assert login_res["role"] == "user"

        who = await client.send_command("test.whoami", {})
        assert who == {"user_id": "alice", "role": "user"}
    finally:
        loop_task.cancel()
        await client.close()
        await server.stop()
        await trace.stop()

    trace_text = trace_path.read_text(encoding="utf-8")
    assert secret_token not in trace_text
    records = [json.loads(line) for line in trace_text.splitlines() if line]
    login_cmds = [r for r in records if r["data"].get("method") == "auth.login"]
    assert len(login_cmds) == 1
    assert login_cmds[0]["data"]["params"] == {"token": "[REDACTED]"}


# 功能：验证关闭鉴权（默认单机模式）时无需 auth.login，连接自动获得 LOCAL_ADMIN 身份
# 设计：auth_enabled=False 启服务后直接调用受保护 handler，确认老客户端完全兼容
async def test_socket_server_auth_disabled_defaults_to_local_admin() -> None:
    port = _free_port()
    server = SocketServer("127.0.0.1", port, auth_enabled=False)

    async def _whoami(_params: dict[str, Any]) -> dict[str, Any]:
        u = get_connection_user()
        return {"user_id": u.user_id, "role": u.role}

    server.register("test.whoami", _whoami)
    await server.start()

    client = SocketClient("127.0.0.1", port)
    await client.connect()
    loop_task = asyncio.create_task(client.run_event_loop())
    try:
        who = await client.send_command("test.whoami", {})
        assert who == {"user_id": LOCAL_ADMIN.user_id, "role": LOCAL_ADMIN.role}
    finally:
        loop_task.cancel()
        await client.close()
        await server.stop()
