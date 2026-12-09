from __future__ import annotations

import sys
from pathlib import Path

import httpx

from my_claude.core.tools.builtin.bash import BashTool
from my_claude.sandbox.client import DisabledBashExecutor, RemoteSandboxExecutor
from my_claude.sandbox.runner import SandboxRunner, build_bwrap_argv
from my_claude.sandbox.server import SandboxHttpServer


# 功能：验证 build_bwrap_argv 强制启用全命名空间隔离、清空环境、只绑定当前用户工作区且不暴露 /data/myclaude 或 /etc/passwd
# 设计：纯函数构造 bwrap 参数列表，分别检查默认断网模式与允许联网模式下的全部安全标志，跨平台可测
def test_build_bwrap_argv_enforces_strict_isolation(tmp_path: Path) -> None:
    ws = tmp_path / "workspaces" / "alice"
    ws.mkdir(parents=True)

    argv = build_bwrap_argv(
        ws,
        "echo hi",
        allow_network=False,
        existing_ro_paths=("/usr", "/bin", "/lib"),
    )
    assert "--unshare-all" in argv
    assert "--die-with-parent" in argv
    assert "--new-session" in argv
    assert "--clearenv" in argv
    assert "--share-net" not in argv
    assert "/proc" in argv
    assert "/data/myclaude" not in argv
    assert "/etc/passwd" not in argv
    assert str(ws.resolve()) in argv
    assert argv[-3:] == ["/bin/sh", "-c", "echo hi"]

    argv_net = build_bwrap_argv(
        ws,
        "curl -V",
        allow_network=True,
        existing_ro_paths=("/usr", "/bin"),
    )
    assert "--share-net" in argv_net


# 功能：验证 require_bwrap=True 且未安装 bwrap 时拒绝静默降级，fail-closed 返回错误
# 设计：显式传入 bwrap_bin="" 模拟缺少 bubblewrap 的环境，断言返回 is_error=True 防止误以为开启了 OS 隔离
async def test_sandbox_runner_fail_closed_when_bwrap_required(tmp_path: Path) -> None:
    runner = SandboxRunner(tmp_path / "ws", require_bwrap=True, bwrap_bin="")
    res = await runner.run("alice", "echo hello")
    assert res.is_error
    assert "bwrap" in res.content


# 功能：端到端验证 SandboxHttpServer + RemoteSandboxExecutor 的鉴权、/healthz 与隔离执行闭环
# 设计：在本地随机端口拉起真实 SandboxHttpServer（require_bwrap=False 以兼容 Windows 本地测试），测试正确令牌放行、错误令牌 401、越界 user_id 被拒
async def test_sandbox_http_server_and_remote_executor(tmp_path: Path) -> None:
    runner = SandboxRunner(tmp_path / "ws", require_bwrap=False, bwrap_bin="")
    server = SandboxHttpServer("127.0.0.1", 0, runner, token="sb-secret-123")
    port = await server.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        async with httpx.AsyncClient() as http:
            hz = await http.get(f"{base_url}/healthz")
            assert hz.status_code == 200
            assert hz.json()["ok"] is True

        # 错误密钥必须被拒绝
        bad_exec = RemoteSandboxExecutor(base_url, token="wrong")
        bad_res = await bad_exec.execute("echo hi", timeout=5, user_id="alice", workspace_root=None)
        assert bad_res.is_error
        assert "401" in bad_res.content

        # 正确密钥通过 BashTool 透明调用远端沙箱执行
        good_exec = RemoteSandboxExecutor(base_url, token="sb-secret-123")
        tool = BashTool(user_id="alice", executor=good_exec)
        cmd = f'"{sys.executable}" -c "import pathlib; print(pathlib.Path.cwd().name)"'
        ok_res = await tool.invoke({"command": cmd})
        assert not ok_res.is_error
        assert "alice" in ok_res.content

        # 非法 user_id（路径穿越尝试）被拒绝
        evil_tool = BashTool(user_id="../bob", executor=good_exec)
        evil_res = await evil_tool.invoke({"command": "echo x"})
        assert evil_res.is_error
        assert evil_res.error_type == "permission_denied"
    finally:
        await server.stop()


# 功能：验证 DisabledBashExecutor 彻底禁用 shell 执行并返回 permission_denied
# 设计：直接通过 BashTool 调用 DisabledBashExecutor，确认不派生任何子进程且返回明确错误类型
async def test_disabled_bash_executor_blocks_all_commands() -> None:
    tool = BashTool(user_id="alice", executor=DisabledBashExecutor())
    res = await tool.invoke({"command": "echo hi"})
    assert res.is_error
    assert res.error_type == "permission_denied"
