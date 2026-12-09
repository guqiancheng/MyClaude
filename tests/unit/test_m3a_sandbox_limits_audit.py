from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from my_claude.core.audit import UsageAuditor
from my_claude.core.bus.events import (
    LlmModelSelectedEvent,
    LlmUsageEvent,
    PermissionGrantedEvent,
    RunFinishedEvent,
)
from my_claude.core.events.bus import EventBus
from my_claude.core.limits import ConcurrencyLimiter, RateLimitedProvider
from my_claude.core.llm.types import LlmResponse
from my_claude.core.subagent.registry import BackgroundTaskRegistry
from my_claude.core.subagent.tool import SpawnAgentTool
from my_claude.core.tools.builtin.bash import BashTool
from my_claude.core.tools.builtin.list_dir import ListDirTool
from my_claude.core.tools.builtin.read_file import ReadFileTool
from my_claude.core.tools.builtin.write_file import WriteFileTool
from my_claude.core.tools.sandbox import (
    build_sanitized_env,
    ensure_user_workspace,
    resolve_in_workspace,
)
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster


# 功能：验证文件工具绑定 workspace_root 后封死绝对路径、.. 穿越、盘符及软链接逃逸
# 设计：在 tmp_path 下构造两个相邻租户目录，测试 read/write/list 对各类逃逸路径全部抛 PermissionError，合法路径放行
async def test_workspace_file_tools_block_all_escapes(tmp_path: Path) -> None:
    ws_alice = ensure_user_workspace(tmp_path / "workspaces", "alice")
    ws_bob = ensure_user_workspace(tmp_path / "workspaces", "bob")
    (ws_bob / "secret.txt").write_text("bob-secret", encoding="utf-8")

    reader = ReadFileTool(workspace_root=ws_alice)
    writer = WriteFileTool(workspace_root=ws_alice)
    lister = ListDirTool(workspace_root=ws_alice)

    # 正常读写
    res_w = await writer.invoke({"path": "sub/note.txt", "content": "alice-note"})
    assert not res_w.is_error
    res_r = await reader.invoke({"path": "sub/note.txt"})
    assert res_r.content == "alice-note"
    res_l = await lister.invoke({"path": "."})
    assert "sub/" in res_l.content

    # 绝对路径、跨租户相对路径、Windows 盘符路径均应被拒绝
    bad_paths = [
        "/etc/passwd",
        str(ws_bob / "secret.txt"),
        "../bob/secret.txt",
        "sub/../../bob/secret.txt",
        "C:\\Windows\\win.ini",
    ]
    for bad in bad_paths:
        with pytest.raises(PermissionError):
            await reader.invoke({"path": bad})
        with pytest.raises(PermissionError):
            await writer.invoke({"path": bad, "content": "x"})
        with pytest.raises(PermissionError):
            await lister.invoke({"path": bad})

    # 若当前系统允许创建符号链接，验证指向工作区外的软链接同样被拦截
    link_path = ws_alice / "escape_link.txt"
    try:
        os.symlink(ws_bob / "secret.txt", link_path)
    except (OSError, NotImplementedError):
        return
    with pytest.raises(PermissionError):
        resolve_in_workspace(ws_alice, "escape_link.txt")


# 功能：验证白名单环境变量清洗彻底剥离高敏密钥，BashTool 子进程看不到 ANTHROPIC_API_KEY 且支持跨平台超时强杀
# 设计：monkeypatch 注入多种敏感 env，用当前 Python 解释器执行检测命令与 sleep 超时命令，兼容 Windows 与 Linux
async def test_bash_sanitized_env_and_cross_platform_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-top-secret")
    monkeypatch.setenv("MYCLAUDE_TOKEN", "myclaude_tk_secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")

    ws = ensure_user_workspace(tmp_path / "ws", "alice")
    env = build_sanitized_env(ws, extra={"ANTHROPIC_API_KEY": "should-drop", "SAFE_VAR": "ok"})
    assert "ANTHROPIC_API_KEY" not in env
    assert "MYCLAUDE_TOKEN" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "PYTHONPATH" not in env
    assert "LD_PRELOAD" not in env
    assert env["HOME"] == str(ws.resolve())
    assert env["SAFE_VAR"] == "ok"

    bash = BashTool(workspace_root=ws, user_id="alice")
    check_cmd = (
        f'"{sys.executable}" -c "import os, pathlib; '
        "print(os.environ.get('ANTHROPIC_API_KEY', 'MISSING'), pathlib.Path.cwd())\""
    )
    res = await bash.invoke({"command": check_cmd})
    assert not res.is_error
    assert "MISSING" in res.content
    assert "sk-ant-top-secret" not in res.content
    assert ws.name in res.content

    timeout_cmd = f'"{sys.executable}" -c "import time; time.sleep(5)"'
    res_to = await bash.invoke({"command": timeout_cmd, "timeout": 1})
    assert res_to.is_error
    assert res_to.error_type == "timeout"


# 功能：验证 SpawnAgentTool 构建子代理工具注册表时透传 workspace_root，防止子代理绕过路径沙箱
# 设计：构造带 workspace_root 的 SpawnAgentTool，调用 _build_child_registry 后尝试用子 read_file 读工作区外路径，断言抛 PermissionError
async def test_spawn_agent_propagates_workspace_root(tmp_path: Path) -> None:
    ws_alice = ensure_user_workspace(tmp_path / "ws", "alice")
    ws_bob = ensure_user_workspace(tmp_path / "ws", "bob")
    (ws_bob / "secret.txt").write_text("nope", encoding="utf-8")

    spawn = SpawnAgentTool(
        provider=MagicMock(),
        parent_bus=EventBus(),
        parent_run_id="r-parent",
        permission_manager=None,
        max_steps=3,
        task_registry=BackgroundTaskRegistry(),
        runs_dir=tmp_path / "runs",
        session_id="sess-a",
        user_id="alice",
        workspace_root=ws_alice,
    )
    child_reg = spawn._build_child_registry(EventBus(), "r-child", None)
    child_read = child_reg.get("read_file")
    assert child_read is not None
    with pytest.raises(PermissionError):
        await child_read.invoke({"path": "../bob/secret.txt"})


# 功能：验证 ConcurrencyLimiter 与 RateLimitedProvider 严格限制单用户与全局并发，且释放后自动回收空闲信号量
# 设计：同时发起 4 个任务（单用户上限 1，全局上限 2），记录同时在飞最大数并断言结束后 tracked_user_count 归零
async def test_concurrency_limiter_caps_and_cleans_up() -> None:
    limiter = ConcurrencyLimiter(max_global=2, max_per_user=1)
    active_global = 0
    max_seen_global = 0
    active_alice = 0
    max_seen_alice = 0

    class _SlowProvider:
        async def chat(self, *args: object, **kwargs: object) -> LlmResponse:
            nonlocal active_global, max_seen_global, active_alice, max_seen_alice
            run_id = str(kwargs.get("run_id", ""))
            active_global += 1
            max_seen_global = max(max_seen_global, active_global)
            if run_id.startswith("alice"):
                active_alice += 1
                max_seen_alice = max(max_seen_alice, active_alice)
            await asyncio.sleep(0.05)
            active_global -= 1
            if run_id.startswith("alice"):
                active_alice -= 1
            return LlmResponse(stop_reason="end_turn", text="ok")

    slow = _SlowProvider()
    p_alice = RateLimitedProvider(slow, limiter, user_id="alice")
    p_bob = RateLimitedProvider(slow, limiter, user_id="bob")
    p_carol = RateLimitedProvider(slow, limiter, user_id="carol")
    bus = EventBus()

    await asyncio.gather(
        p_alice.chat([], [], bus, run_id="alice-1"),
        p_alice.chat([], [], bus, run_id="alice-2"),
        p_bob.chat([], [], bus, run_id="bob-1"),
        p_carol.chat([], [], bus, run_id="carol-1"),
    )

    assert max_seen_alice == 1
    assert max_seen_global <= 2
    assert limiter.tracked_user_count() == 0


# 功能：验证 UsageAuditor 按租户/会话/模型落盘 usage.jsonl 与 permissions.jsonl，并支持按大小轮转
# 设计：通过 broadcaster 绑定 run 归属，设置极小 max_bytes 触发轮转，断言主文件与 .1 备份内容字段齐全
async def test_usage_auditor_records_and_rotates(tmp_path: Path) -> None:
    broadcaster = IpcEventBroadcaster()
    broadcaster.bind_run("run-1", "sess-a", user_id="alice")
    auditor = UsageAuditor(tmp_path / "audit", broadcaster=broadcaster, max_bytes=200)

    await auditor.handle(
        LlmModelSelectedEvent(run_id="run-1", model="claude-sonnet-4-6", strategy="static", ts="t0")
    )
    await auditor.handle(
        LlmUsageEvent(
            run_id="run-1",
            input_tokens=100,
            output_tokens=40,
            cache_read_input_tokens=80,
            cache_creation_input_tokens=0,
            ts="t1",
        )
    )
    await auditor.handle(
        LlmUsageEvent(
            run_id="run-1",
            input_tokens=120,
            output_tokens=50,
            cache_read_input_tokens=90,
            cache_creation_input_tokens=0,
            ts="t2",
        )
    )
    await auditor.handle(
        PermissionGrantedEvent(run_id="run-1", tool_use_id="tu-1", decision="allow_once", ts="t3")
    )
    await auditor.handle(RunFinishedEvent(run_id="run-1", status="success", steps=1, ts="t4"))

    usage_file = tmp_path / "audit" / "usage.jsonl"
    rotated_file = tmp_path / "audit" / "usage.jsonl.1"
    perm_file = tmp_path / "audit" / "permissions.jsonl"
    assert usage_file.exists()
    assert rotated_file.exists()
    assert perm_file.exists()

    first_row = json.loads(rotated_file.read_text(encoding="utf-8").splitlines()[0])
    assert first_row["user_id"] == "alice"
    assert first_row["session_id"] == "sess-a"
    assert first_row["model"] == "claude-sonnet-4-6"
    assert first_row["input_tokens"] == 100

    perm_row = json.loads(perm_file.read_text(encoding="utf-8").splitlines()[0])
    assert perm_row["user_id"] == "alice"
    assert perm_row["decision"] == "allow_once"
