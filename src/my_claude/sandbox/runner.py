from __future__ import annotations

import asyncio
import os
import shutil
import signal
import sys
from pathlib import Path

from my_claude.core.tools.base import ToolResult
from my_claude.core.tools.builtin.bash import LocalBashExecutor
from my_claude.core.tools.sandbox import build_sanitized_env, ensure_user_workspace

_MAX_OUTPUT_BYTES = 64 * 1024
_USRMERGE_CANDIDATES: tuple[str, ...] = ("/bin", "/sbin", "/lib", "/lib64")


# 构造 bubblewrap (bwrap) 命令行参数：兼容 Ubuntu usrmerge 软链接，仅绑定当前用户工作区
def build_bwrap_argv(
    workspace_root: Path,
    command: str,
    *,
    bwrap_bin: str = "bwrap",
    allow_network: bool = False,
    existing_ro_paths: tuple[str, ...] | None = None,
    symlink_paths: dict[str, str] | None = None,
) -> list[str]:
    ws_str = str(workspace_root.expanduser().resolve())

    argv: list[str] = [
        bwrap_bin,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
    ]
    if allow_network:
        argv.append("--share-net")

    if existing_ro_paths is not None or symlink_paths is not None:
        for p in existing_ro_paths or ():
            argv.extend(["--ro-bind", p, p])
        for link_path, target in (symlink_paths or {}).items():
            argv.extend(["--symlink", target, link_path])
    else:
        if Path("/usr").is_dir():
            argv.extend(["--ro-bind", "/usr", "/usr"])
        for p in _USRMERGE_CANDIDATES:
            candidate = Path(p)
            if candidate.is_symlink():
                argv.extend(["--symlink", os.readlink(candidate), p])
            elif candidate.is_dir():
                argv.extend(["--ro-bind", p, p])

    if allow_network and Path("/etc/resolv.conf").exists():
        argv.extend(["--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf"])
    if allow_network and Path("/etc/ssl").exists():
        argv.extend(["--ro-bind", "/etc/ssl", "/etc/ssl"])

    argv.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
            ws_str,
            "/workspace",
            "--chdir",
            "/workspace",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/local/bin:/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/workspace",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "/bin/sh",
            "-c",
            command,
        ]
    )
    return argv


class SandboxRunner:
    # 独立沙箱容器内的命令执行器：优先用 bwrap 做 OS 级隔离，缺失时按策略报错或回退受限执行
    def __init__(
        self,
        workspaces_root: Path,
        *,
        allow_network: bool = False,
        require_bwrap: bool = True,
        bwrap_bin: str | None = None,
    ) -> None:
        self._workspaces_root = workspaces_root.expanduser().resolve()
        self._allow_network = allow_network
        self._require_bwrap = require_bwrap
        self._bwrap_bin = bwrap_bin if bwrap_bin is not None else shutil.which("bwrap")
        self._fallback = LocalBashExecutor()

    # 返回当前环境是否已检测到可用的 bubblewrap 二进制
    @property
    def bwrap_available(self) -> bool:
        return bool(self._bwrap_bin)

    # 在隔离工作区中执行指定用户的单条 shell 命令
    async def run(self, user_id: str, command: str, timeout: int = 60) -> ToolResult:
        try:
            workspace = ensure_user_workspace(self._workspaces_root, user_id)
        except PermissionError as exc:
            return ToolResult(content=str(exc), is_error=True, error_type="permission_denied")

        if not self._bwrap_bin:
            if self._require_bwrap:
                return ToolResult(
                    content="sandbox error: bubblewrap (bwrap) is required but not installed",
                    is_error=True,
                    error_type="runtime_error",
                )
            return await self._fallback.execute(
                command, timeout=timeout, user_id=user_id, workspace_root=workspace
            )

        argv = build_bwrap_argv(
            workspace,
            command,
            bwrap_bin=self._bwrap_bin,
            allow_network=self._allow_network,
        )

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=build_sanitized_env(workspace),
                start_new_session=(sys.platform != "win32"),
            )
            try:
                stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            except TimeoutError:
                if sys.platform != "win32":
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        proc.kill()
                else:
                    proc.kill()
                await proc.communicate()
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
