from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from my_claude.core.tools.base import BaseTool, ToolResult
from my_claude.core.tools.sandbox import build_sanitized_env

_MAX_OUTPUT_BYTES = 64 * 1024  # 64 KB
_DEFAULT_TIMEOUT = 60


class BashExecutor(Protocol):
    # 执行单条 shell 命令并返回 ToolResult（供本地执行器与远端沙箱执行器共用契约）
    async def execute(
        self,
        command: str,
        *,
        timeout: int,
        user_id: str,
        workspace_root: Path | None,
    ) -> ToolResult: ...


# 跨平台强杀子进程及其整个进程树，避免超时后孙进程残留拖垮宿主或容器
async def _kill_process_tree(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    if sys.platform == "win32":
        try:
            killer = await asyncio.create_subprocess_exec(
                "taskkill",
                "/PID",
                str(proc.pid),
                "/T",
                "/F",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(killer.wait(), timeout=5.0)
        except Exception:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
    try:
        await asyncio.wait_for(proc.communicate(), timeout=5.0)
    except Exception:
        pass


class LocalBashExecutor:
    # 初始化本地命令行执行器；单机开发模式可开启 preserve_user_home 保留家目录环境变量
    def __init__(self, *, preserve_user_home: bool = False) -> None:
        self._preserve_user_home = preserve_user_home

    # 本机/单容器执行器：绑定 cwd、注入白名单净化环境变量，并在超时时强杀进程树
    # 注意：同容器内仅防误操作与 env 泄密；多人不可信命令须使用独立沙箱执行器（M3b）
    async def execute(
        self,
        command: str,
        *,
        timeout: int,
        user_id: str,
        workspace_root: Path | None,
    ) -> ToolResult:
        _ = user_id
        cwd_str: str | None = None
        if workspace_root is not None:
            resolved = workspace_root.expanduser().resolve()
            if self._preserve_user_home:
                if not resolved.is_dir():
                    return ToolResult(
                        content=f"workspace directory does not exist: {resolved}",
                        is_error=True,
                        error_type="runtime_error",
                    )
            else:
                resolved.mkdir(parents=True, exist_ok=True)
            cwd_str = str(resolved)

        env = build_sanitized_env(
            workspace_root, preserve_user_home=self._preserve_user_home
        )
        kwargs: dict[str, Any] = {
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.STDOUT,
            "cwd": cwd_str,
            "env": env,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True

        try:
            proc = await asyncio.create_subprocess_shell(command, **kwargs)
            try:
                stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            except TimeoutError:
                await _kill_process_tree(proc)
                return ToolResult(
                    content=f"[timeout after {timeout}s]",
                    is_error=True,
                    error_type="timeout",
                )
        except Exception as exc:
            return ToolResult(content=str(exc), is_error=True, error_type="runtime_error")

        output = stdout_bytes.decode("utf-8", errors="replace")
        if len(stdout_bytes) > _MAX_OUTPUT_BYTES:
            output = output[:_MAX_OUTPUT_BYTES] + "\n[truncated]"

        returncode = proc.returncode or 0
        if returncode != 0:
            return ToolResult(
                content=f"[exit {returncode}]\n{output}",
                is_error=True,
                error_type="runtime_error",
            )
        return ToolResult(content=output or "[no output]")


class BashParams(BaseModel):
    model_config = ConfigDict(extra="ignore")
    command: str
    timeout: int = Field(default=_DEFAULT_TIMEOUT, ge=1, le=120)


class BashTool(BaseTool):
    params_model = BashParams
    name = "bash"
    description = (
        "Execute a shell command and return its output (stdout + stderr combined). "
        "Non-interactive only — commands requiring user input will hang and time out. "
        "Prefer short, focused commands. Output is truncated at 64 KB."
    )
    input_schema: dict[str, object] = {
        "type": "object",
        "properties": {
            "command": {
                "type": "string",
                "description": "Shell command to execute.",
            },
            "timeout": {
                "type": "integer",
                "description": f"Maximum seconds to wait (default {_DEFAULT_TIMEOUT}, max 120).",
            },
        },
        "required": ["command"],
    }

    # 初始化命令行工具，支持绑定用户工作区、租户标识及可替换的执行器（本地或远端沙箱）
    def __init__(
        self,
        workspace_root: Path | None = None,
        *,
        user_id: str = "local",
        executor: BashExecutor | None = None,
        preserve_user_home: bool = False,
    ) -> None:
        self._workspace_root = workspace_root
        self._user_id = user_id
        self._executor: BashExecutor = executor or LocalBashExecutor(
            preserve_user_home=preserve_user_home
        )

    # 校验参数并委托给已配置的执行器运行命令
    async def invoke(self, params: dict[str, object]) -> ToolResult:
        p = BashParams.model_validate(params)
        return await self._executor.execute(
            p.command,
            timeout=p.timeout,
            user_id=self._user_id,
            workspace_root=self._workspace_root,
        )
