from __future__ import annotations

import asyncio
import socket
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from my_claude.core.app import CoreApp
from my_claude.core.auth import AuthManager, generate_token, hash_token
from my_claude.core.bus.envelope import FORBIDDEN
from my_claude.core.session.manager import SessionManager
from my_claude.core.session.store import TenantSessionStore
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster
from my_claude.core.transport.socket_server import SocketServer
from my_claude.web.app import create_web_app, is_origin_allowed


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# 功能：验证 Web 网关全部 HTTP 响应携带 CSP/X-Frame-Options/nosniff 防护头，且静态脚本零 innerHTML
# 设计：请求 / 与 /healthz 断言安全头，并扫描 static/app.js 确保完全杜绝 innerHTML 等存储型 XSS 入口
def test_web_security_headers_and_no_innerhtml() -> None:
    app = create_web_app(core_host="127.0.0.1", core_port=_free_port())
    client = TestClient(app)

    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "script-src 'self'" in r_idx.headers["content-security-policy"]
    assert r_idx.headers["x-frame-options"] == "DENY"
    assert r_idx.headers["x-content-type-options"] == "nosniff"

    r_hz = client.get("/healthz")
    assert r_hz.status_code == 200
    assert r_hz.json()["ok"] is True

    # core 未启动时 /readyz 必须返回 503
    r_rz = client.get("/readyz")
    assert r_rz.status_code == 503

    app_js = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "my_claude"
        / "web"
        / "static"
        / "app.js"
    ).read_text(encoding="utf-8")
    assert "innerHTML" not in app_js
    assert "outerHTML" not in app_js
    assert "document.write" not in app_js


# 功能：验证 Origin 校验函数正确放行同源与白名单，拒绝缺失或跨站 Origin
# 设计：纯函数单测覆盖同源、白名单、缺失 Origin 与跨站域名四种边界，防 CSWSH 劫持
def test_origin_validation_rules() -> None:
    assert is_origin_allowed("https://myclaude.dept.com", "myclaude.dept.com")
    assert not is_origin_allowed("https://evil.example", "myclaude.dept.com")
    assert not is_origin_allowed(None, "myclaude.dept.com")
    assert is_origin_allowed(
        "https://app.dept.com",
        "internal:8080",
        allowed_origins={"https://app.dept.com"},
    )


# 功能：验证 /ws 拒绝 URL query 携带 token 与非法 Origin，并在首帧鉴权后实现双浏览器会话隔离
# 设计：启动真实带鉴权的 SocketServer + CoreApp，用 TestClient 建立双 WebSocket 分别验证 URL 拦截、Origin 拦截、方法白名单与跨租户 FORBIDDEN
async def test_ws_gateway_auth_origin_and_tenant_isolation(tmp_path: Path) -> None:
    tk_alice = generate_token()
    tk_bob = generate_token()
    users_file = tmp_path / "users.toml"
    users_file.write_text(
        "\n".join(
            [
                "[[users]]",
                'id = "alice"',
                'role = "user"',
                f'token_hash = "{hash_token(tk_alice)}"',
                "",
                "[[users]]",
                'id = "bob"',
                'role = "user"',
                f'token_hash = "{hash_token(tk_bob)}"',
                "",
            ]
        ),
        encoding="utf-8",
    )

    core = CoreApp()
    core._auth_manager = AuthManager.from_toml(users_file)
    core._broadcaster = IpcEventBroadcaster()
    core._bus.subscribe(core._broadcaster.handle)
    store = TenantSessionStore(tmp_path, multi_tenant=True)
    core._tenant_store = store
    core._sessions = SessionManager(
        store,
        runner_factory=MagicMock(),
        bus=core._bus,
        broadcaster=core._broadcaster,
    )

    port = _free_port()
    server = SocketServer("127.0.0.1", port, core._broadcaster, auth_enabled=True)
    core._server = server
    server.register("core.ping", core._ping_handler)
    server.register("auth.login", core._auth_login_handler)
    server.register("session.create", core._session_create_handler)
    server.register("session.list", core._session_list_handler)
    server.register("session.get_history", core._session_history_handler)
    server.register("event.subscribe", core._subscribe_handler)
    await server.start()

    web_app = create_web_app(
        core_host="127.0.0.1",
        core_port=port,
        allowed_origins={"http://testserver"},
    )

    def _run_sync_client() -> None:
        with TestClient(web_app) as client:
            # core 启动后 /readyz 返回 200
            rz = client.get("/readyz")
            assert rz.status_code == 200
            assert rz.json()["ok"] is True

            # URL query 带 token 必须被 4400 拒绝
            with pytest.raises(WebSocketDisconnect) as exc_url:
                with client.websocket_connect(
                    f"/ws?token={tk_alice}",
                    headers={"origin": "http://testserver"},
                ):
                    pass
            assert exc_url.value.code == 4400

            # 跨站 Origin 必须被 4403 拒绝
            with pytest.raises(WebSocketDisconnect) as exc_orig:
                with client.websocket_connect(
                    "/ws",
                    headers={"origin": "https://evil.example"},
                ):
                    pass
            assert exc_orig.value.code == 4403

            # 正常双浏览器独立 WS 连接：Alice 创建会话，Bob 无法读取或订阅
            with (
                client.websocket_connect("/ws", headers={"origin": "http://testserver"}) as ws_a,
                client.websocket_connect("/ws", headers={"origin": "http://testserver"}) as ws_b,
            ):
                ws_a.send_json({"id": "1", "method": "auth.login", "params": {"token": tk_alice}})
                res_a = ws_a.receive_json()
                assert res_a["kind"] == "response" and res_a["result"]["user_id"] == "alice"

                ws_b.send_json({"id": "1", "method": "auth.login", "params": {"token": tk_bob}})
                res_b = ws_b.receive_json()
                assert res_b["kind"] == "response" and res_b["result"]["user_id"] == "bob"

                # 非白名单方法被网关拦截
                ws_a.send_json({"id": "2", "method": "debug.drop_db", "params": {}})
                bad_m = ws_a.receive_json()
                assert bad_m["kind"] == "error" and bad_m["code"] == -32601

                # Alice 创建会话
                ws_a.send_json({"id": "3", "method": "session.create", "params": {"mode": "chat"}})
                created = ws_a.receive_json()
                sid_a = created["result"]["session_id"]

                # Bob 试图读取 Alice 历史必须返回 FORBIDDEN
                ws_b.send_json(
                    {"id": "2", "method": "session.get_history", "params": {"session_id": sid_a}}
                )
                err_b = ws_b.receive_json()
                assert err_b["kind"] == "error" and err_b["code"] == FORBIDDEN

    try:
        await asyncio.to_thread(_run_sync_client)
    finally:
        await server.stop()
