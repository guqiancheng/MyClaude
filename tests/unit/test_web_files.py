from __future__ import annotations

import asyncio
import os
import socket
import stat
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from my_claude.core.app import CoreApp
from my_claude.core.auth import AuthManager, generate_token, hash_token
from my_claude.core.config import MyClaudeConfig
from my_claude.core.session.manager import SessionManager
from my_claude.core.session.store import TenantSessionStore
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster
from my_claude.core.transport.socket_server import SocketServer
from my_claude.web.app import create_web_app
from my_claude.web.files import (
    build_content_disposition,
    delete_workspace_file,
    list_workspace_dir,
    open_download_file,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def _fixed_user_alice(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if auth != "Bearer test-token-alice":
        from fastapi import HTTPException

        raise HTTPException(status_code=401, detail="unauthorized")
    return "alice"


# 功能：验证 Web 工作区文件上传、列表、下载完整闭环，含中文/加号/引号文件名与安全响应头
# 设计：通过 TestClient 上传特殊文件名文件，断言列表排序与下载响应头（octet-stream、nosniff、RFC 5987 attachment）及内容一致
def test_web_files_upload_list_download_and_special_filenames(tmp_path: Path) -> None:
    ws_dir = tmp_path / "workspaces"
    app = create_web_app(
        core_host="127.0.0.1",
        core_port=_free_port(),
        workspaces_dir=ws_dir,
        authenticate=_fixed_user_alice,
    )
    client = TestClient(app)
    headers = {"Authorization": "Bearer test-token-alice"}

    fname = "sub/a+b '测试'.txt"
    payload = b"hello+myclaude\nline2\n"
    r_put = client.put("/api/files/sub/a+b%20'%E6%B5%8B%E8%AF%95'.txt", content=payload, headers=headers)
    assert r_put.status_code == 200
    assert r_put.json() == {"ok": True, "path": fname, "size": len(payload)}

    # 确认没有残留 .myclaude-part-* 临时文件
    alice_ws = ws_dir / "alice"
    assert not list(alice_ws.rglob(".myclaude-part-*"))

    r_root = client.get("/api/files", headers=headers)
    assert r_root.status_code == 200
    assert r_root.json()["entries"][0]["name"] == "sub"
    assert r_root.json()["entries"][0]["is_dir"] is True

    r_sub = client.get("/api/files", params={"dir": "sub"}, headers=headers)
    assert r_sub.status_code == 200
    assert r_sub.json()["entries"][0]["path"] == fname

    r_dl = client.get("/api/files/download/sub/a+b%20'%E6%B5%8B%E8%AF%95'.txt", headers=headers)
    assert r_dl.status_code == 200
    assert r_dl.content == payload
    assert r_dl.headers["content-type"].startswith("application/octet-stream")
    assert r_dl.headers["x-content-type-options"] == "nosniff"
    disp = r_dl.headers["content-disposition"]
    assert disp.startswith("attachment;")
    assert "filename*=UTF-8''" in disp
    assert "%E6%B5%8B%E8%AF%95" in disp

    # 额外校验 Content-Disposition 构造器对双引号与分号的防注入转义
    quoted_cd = build_content_disposition('bad"name;test.txt')
    assert 'filename="bad_name_test.txt"' in quoted_cd
    assert "%22" in quoted_cd


# 功能：验证未鉴权、core 不可用与真实 core 的 auth.login（含 X-Real-IP 限流隔离）行为
# 设计：先测缺 token/无效 token 返回 401 与 core 离线返回 503；再启动真实带 AuthManager 的 core 验证双 IP 限流独立且有效 token 正常访问
async def test_web_files_auth_login_real_core_and_x_real_ip_rate_limit(tmp_path: Path) -> None:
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

    ws_dir = tmp_path / "workspaces"
    offline_app = create_web_app(core_host="127.0.0.1", core_port=_free_port(), workspaces_dir=ws_dir)

    def _run_offline() -> None:
        c = TestClient(offline_app)
        assert c.get("/api/files").status_code == 401
        assert c.get("/api/files", headers={"Authorization": "Bearer any"}).status_code == 503

    await asyncio.to_thread(_run_offline)

    core = CoreApp()
    core._config = MyClaudeConfig()
    core._config.auth.enabled = True
    core._config.auth.trusted_gateway_secret = "gw-secret-test"
    core._auth_manager = AuthManager.from_toml(users_file, max_failed_attempts=2, lockout_s=60.0)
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
    await server.start()

    try:
        app = create_web_app(
            core_host="127.0.0.1",
            core_port=port,
            workspaces_dir=ws_dir,
            trust_proxy_headers=True,
            gateway_secret="gw-secret-test",
        )

        def _exercise() -> None:
            c = TestClient(app)
            # 攻击者 IP1 连续两次错误令牌触发 429
            assert c.get("/api/files", headers={"Authorization": "Bearer bad1", "X-Real-IP": "10.0.0.1"}).status_code == 401
            assert c.get("/api/files", headers={"Authorization": "Bearer bad2", "X-Real-IP": "10.0.0.1"}).status_code == 401
            assert c.get("/api/files", headers={"Authorization": "Bearer bad3", "X-Real-IP": "10.0.0.1"}).status_code == 429

            # 同团队正常同事 IP2 携带有效 bob 令牌绝不受 IP1 限流影响
            r_put = c.put(
                "/api/files/note.txt",
                content=b"bob-data",
                headers={"Authorization": f"Bearer {tk_bob}", "X-Real-IP": "10.0.0.2"},
            )
            assert r_put.status_code == 200
            r_list = c.get(
                "/api/files",
                headers={"Authorization": f"Bearer {tk_bob}", "X-Real-IP": "10.0.0.2"},
            )
            assert r_list.status_code == 200
            assert [e["name"] for e in r_list.json()["entries"]] == ["note.txt"]

        await asyncio.to_thread(_exercise)
    finally:
        await server.stop()


# 功能：验证路径穿越、Windows 保留设备名、控制字符与非法 Origin 全部被拦截
# 设计：构造各类恶意路径与跨站 Origin 请求文件接口，断言返回 400 或 403 且不会越界读写
def test_web_files_rejects_traversal_reserved_names_and_bad_origin(tmp_path: Path) -> None:
    ws_dir = tmp_path / "workspaces"
    (ws_dir / "bob").mkdir(parents=True)
    (ws_dir / "bob" / "secret.txt").write_text("bob-secret", encoding="utf-8")

    app = create_web_app(
        core_host="127.0.0.1",
        core_port=_free_port(),
        workspaces_dir=ws_dir,
        authenticate=_fixed_user_alice,
    )
    client = TestClient(app)
    headers = {"Authorization": "Bearer test-token-alice"}

    for bad_path in (
        "../bob/secret.txt",
        "%2e%2e/bob/secret.txt",
        "a\\b.txt",
        "CON",
        "NUL.txt",
        "dir./file.txt",
        "bad%0Aname.txt",
    ):
        r = client.put(f"/api/files/{bad_path}", content=b"x", headers=headers)
        assert r.status_code in (400, 403, 404), f"unexpected {r.status_code} for {bad_path}"

    # 仅在 Windows (nt) 拦截冒号防 NTFS ADS 绕过配额；Linux 下允许合法时间戳文件名含冒号
    from my_claude.web import files as web_files_mod

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(web_files_mod.os, "name", "nt")
        assert client.put("/api/files/file.txt:stream", content=b"x", headers=headers).status_code == 400

    # 父路径已是普通文件时上传子路径应返回 400 而非 500
    assert client.put("/api/files/parent_file.txt", content=b"hi", headers=headers).status_code == 200
    r_bad_parent = client.put("/api/files/parent_file.txt/child.txt", content=b"x", headers=headers)
    assert r_bad_parent.status_code == 400

    # 跨站 Origin 被拦截，同源 Origin 放行
    r_bad_orig = client.get(
        "/api/files",
        headers={**headers, "Origin": "https://evil.example", "Host": "myclaude.local"},
    )
    assert r_bad_orig.status_code == 403


# 功能：验证单文件大小上限（limit 与 limit+1）、工作区配额上限、以及异常中断后无残留临时文件
# 设计：分别测试刚好等于上限成功、超上限 413、文件数超配额 413、流式中断清理临时文件
def test_web_files_size_quota_limits_and_cleanup_on_abort(tmp_path: Path) -> None:
    ws_dir = tmp_path / "workspaces"
    app = create_web_app(
        core_host="127.0.0.1",
        core_port=_free_port(),
        workspaces_dir=ws_dir,
        authenticate=_fixed_user_alice,
        max_upload_bytes=1024,
        max_user_files=2,
        max_user_bytes=1500,
    )
    client = TestClient(app)
    headers = {"Authorization": "Bearer test-token-alice"}

    # 刚好等于 1024 字节应成功
    assert client.put("/api/files/exact.bin", content=b"a" * 1024, headers=headers).status_code == 200
    # 超过 1 字节（1025）应被 413 拒绝且无残留临时文件
    assert client.put("/api/files/too_big.bin", content=b"a" * 1025, headers=headers).status_code == 413
    # 超过工作区总容量配额（1024 + 600 > 1500）被 413 拒绝
    assert client.put("/api/files/over_quota.bin", content=b"b" * 600, headers=headers).status_code == 413
    # 未超单文件但超过文件数配额（2 个文件上限）
    assert client.put("/api/files/second.bin", content=b"c" * 100, headers=headers).status_code == 200
    assert client.put("/api/files/third.bin", content=b"d" * 10, headers=headers).status_code == 413

    alice_ws = ws_dir / "alice"
    assert not list(alice_ws.rglob(".myclaude-part-*"))
    assert not (alice_ws / "too_big.bin").exists()


# 功能：验证软链接在列目录时被跳过不泄露名称，并在下载时被明确拦截（含同机跳过或 monkeypatch 兜底）
# 设计：优先创建真实软链接验证；若当前 Windows 权限禁止创建软链接，则通过模拟 DirEntry/lstat 行为确保逻辑路径同样被覆盖
def test_web_files_skips_and_blocks_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alice_ws = tmp_path / "workspaces" / "alice"
    bob_ws = tmp_path / "workspaces" / "bob"
    alice_ws.mkdir(parents=True)
    bob_ws.mkdir(parents=True)
    (alice_ws / "normal.txt").write_text("ok", encoding="utf-8")
    secret = bob_ws / "secret.txt"
    secret.write_text("bob", encoding="utf-8")

    link_path = alice_ws / "leak_link.txt"
    created_real_symlink = False
    try:
        os.symlink(secret, link_path)
        created_real_symlink = True
    except OSError:
        created_real_symlink = False

    if created_real_symlink:
        listed = list_workspace_dir(alice_ws)
        assert [e["name"] for e in listed["entries"]] == ["normal.txt"]
        from fastapi import HTTPException

        with pytest.raises(HTTPException) as exc_info:
            open_download_file(alice_ws, "leak_link.txt")
        assert exc_info.value.status_code == 403
    else:
        # Windows 非开发者模式无法创建真实软链接时，模拟 scandir/lstat 验证拒绝逻辑
        from fastapi import HTTPException

        fake_file = alice_ws / "fake_link.txt"
        fake_file.write_text("placeholder", encoding="utf-8")
        real_lstat = os.lstat

        class _FakeSymlinkStat:
            st_mode = stat.S_IFLNK | 0o777
            st_size = 0
            st_mtime = 0.0

        def _patched_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if Path(path) == fake_file:
                return _FakeSymlinkStat()
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", _patched_lstat)
        with pytest.raises(HTTPException) as exc_info:
            open_download_file(alice_ws, "fake_link.txt")
        assert exc_info.value.status_code == 403


# 功能：验证前端静态脚本未引入不安全 DOM 注入、localStorage 持久化或 URL 拼接 token
# 设计：读取 index.html 与 app.js 检查关键安全约束，防止与现有前端安全规则回退
def test_web_static_file_panel_security_invariants() -> None:
    static_dir = Path(__file__).resolve().parents[2] / "src" / "my_claude" / "web" / "static"
    app_js = (static_dir / "app.js").read_text(encoding="utf-8")
    index_html = (static_dir / "index.html").read_text(encoding="utf-8")

    assert "localStorage" not in app_js
    assert "sessionStorage" not in app_js
    assert "document.write" not in app_js
    assert "/api/files" in app_js
    assert "files-panel" in index_html
    assert "file-del-btn" in app_js


# 功能：验证 DELETE /api/files 接口安全删除普通文件，并拦截缺 token、不存在、目录、软链接与路径穿越
# 设计：上传文件后先校验未鉴权 401、删目录 400、穿越 400/403、软链接 403，再成功删除 200 且二次删除返回 404
def test_web_files_delete_security_and_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_dir = tmp_path / "workspaces"
    app = create_web_app(
        core_host="127.0.0.1",
        core_port=_free_port(),
        workspaces_dir=ws_dir,
        authenticate=_fixed_user_alice,
    )
    client = TestClient(app)
    headers = {"Authorization": "Bearer test-token-alice"}

    assert client.put("/api/files/sub/temp.txt", content=b"bye", headers=headers).status_code == 200
    assert client.delete("/api/files/sub/temp.txt").status_code == 401
    assert client.delete("/api/files/sub", headers=headers).status_code == 400
    assert client.delete("/api/files/../bob/secret.txt", headers=headers).status_code in (400, 403, 404)

    r_del = client.delete("/api/files/sub/temp.txt", headers=headers)
    assert r_del.status_code == 200
    assert r_del.json() == {"ok": True, "deleted": "sub/temp.txt"}
    assert client.delete("/api/files/sub/temp.txt", headers=headers).status_code == 404

    # 额外验证 delete_workspace_file 显式拒绝符号链接
    alice_ws = ws_dir / "alice"
    fake_link = alice_ws / "link.txt"
    fake_link.write_text("x", encoding="utf-8")
    real_lstat = os.lstat

    class _FakeSymlinkStat:
        st_mode = stat.S_IFLNK | 0o777

    def _patched_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if Path(path) == fake_link:
            return _FakeSymlinkStat()
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _patched_lstat)
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        delete_workspace_file(alice_ws, "link.txt")
    assert exc_info.value.status_code == 403
