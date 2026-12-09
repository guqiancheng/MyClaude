from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from my_claude.core.config import MyClaudeConfig
from my_claude.core.transport.socket_client import SocketClient

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_STALE_LOCK_SECONDS = 10.0


# 返回守护进程 PID 文件路径（遵循 config.data_path，兼容 TOML 与环境变量）
def _pid_file(config: MyClaudeConfig) -> Path:
    return config.data_path / "myclaude-core.pid"


# 返回自动拉起互斥锁文件路径
def _autostart_lock_file(config: MyClaudeConfig) -> Path:
    return config.data_path / "myclaude-core.autostart.lock"


# 返回守护进程自动拉起日志文件路径
def _autostart_log_file(config: MyClaudeConfig) -> Path:
    return config.data_path / "logs" / "autostart.log"


# 判断目标地址是否属于本机回环地址，防止向远程地址误拉起本机进程
def _is_loopback_host(host: str) -> bool:
    return host.strip().lower() in _LOOPBACK_HOSTS


# 向 daemon 发送真实 core.ping 验证就绪并校验协议响应，失败返回 None
async def _core_ping(config: MyClaudeConfig, timeout: float = 1.5) -> dict[str, Any] | None:
    client = SocketClient(config.host, config.port)
    loop_task: asyncio.Task[None] | None = None
    try:
        await asyncio.wait_for(client.connect(), timeout=timeout)
        loop_task = asyncio.create_task(client.run_event_loop())
        pong = await asyncio.wait_for(
            client.send_command("core.ping", {"client": "myclaude-cli"}),
            timeout=timeout,
        )
        if "protocol_version" not in pong and "server_version" not in pong:
            return None
        return pong
    except Exception:
        return None
    finally:
        if loop_task is not None and not loop_task.done():
            loop_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await loop_task
        with contextlib.suppress(Exception):
            await client.close()


# 读取守护进程启动日志末尾若干行用于故障定位
def _read_log_tail(log_path: Path, max_lines: int = 20) -> str:
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not lines:
        return ""
    return "\n".join(lines[-max_lines:])


# 跨平台后台拉起 myclaude-core 子进程，日志写入 autostart.log
def _spawn_core(config: MyClaudeConfig) -> tuple[subprocess.Popen[bytes], Path]:
    log_path = _autostart_log_file(config)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
        )
    else:
        kwargs["start_new_session"] = True

    with log_path.open("ab") as log_fp:
        proc = subprocess.Popen(
            [sys.executable, "-m", "my_claude.core"],
            stdin=subprocess.DEVNULL,
            stdout=log_fp,
            stderr=log_fp,
            **kwargs,
        )
    return proc, log_path


# 尝试抢占自动拉起锁文件，若发现超过 10s 的陈旧锁则自动清理后重试
def _acquire_autostart_lock(lock_path: Path) -> bool:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    for _attempt in range(2):
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, str(os.getpid()).encode("ascii"))
            finally:
                os.close(fd)
            return True
        except FileExistsError:
            try:
                age = time.time() - lock_path.stat().st_mtime
            except OSError:
                continue
            if age > _STALE_LOCK_SECONDS:
                lock_path.unlink(missing_ok=True)
                continue
            return False
    return False


# 拼接超时或早退时的诊断信息（附带 autostart.log 尾部）
def _format_autostart_failure(prefix: str, log_path: Path) -> str:
    tail = _read_log_tail(log_path)
    if tail:
        return f"{prefix}\n--- autostart.log tail ---\n{tail}"
    return prefix


# 确保本地 core 已就绪；未运行且目标为本机回环时自动并发安全拉起并等待 core.ping
def ensure_local_core_running(
    config: MyClaudeConfig,
    *,
    timeout: float = 12.0,
) -> tuple[bool, str]:
    if asyncio.run(_core_ping(config, timeout=1.5)) is not None:
        return True, ""

    no_autostart = os.environ.get("MYCLAUDE_NO_AUTOSTART", "").strip().lower()
    if no_autostart in {"1", "true", "yes"}:
        return False, (
            f"core not running ({config.host}:{config.port}); "
            "autostart disabled by MYCLAUDE_NO_AUTOSTART"
        )

    if not _is_loopback_host(config.host):
        return False, f"core not running at remote host {config.host}:{config.port}"

    lock_path = _autostart_lock_file(config)
    deadline = time.monotonic() + timeout
    acquired = _acquire_autostart_lock(lock_path)

    if not acquired:
        while time.monotonic() < deadline:
            if asyncio.run(_core_ping(config, timeout=1.5)) is not None:
                return True, ""
            if _acquire_autostart_lock(lock_path):
                acquired = True
                break
            time.sleep(0.2)
        if not acquired:
            return False, _format_autostart_failure(
                f"timed out waiting for core at {config.host}:{config.port}",
                _autostart_log_file(config),
            )

    try:
        if asyncio.run(_core_ping(config, timeout=1.5)) is not None:
            return True, ""

        proc, log_path = _spawn_core(config)
        while time.monotonic() < deadline:
            rc = proc.poll()
            if rc is not None:
                return False, _format_autostart_failure(
                    f"core exited early with code {rc} ({config.host}:{config.port})",
                    log_path,
                )
            if asyncio.run(_core_ping(config, timeout=1.5)) is not None:
                pid_file = _pid_file(config)
                pid_file.parent.mkdir(parents=True, exist_ok=True)
                pid_file.write_text(str(proc.pid), encoding="utf-8")
                return True, ""
            time.sleep(0.2)

        return False, _format_autostart_failure(
            f"timed out waiting for core startup ({config.host}:{config.port})",
            log_path,
        )
    finally:
        lock_path.unlink(missing_ok=True)


# 打印 daemon 当前状态（running / not running）
def cmd_core_status(config: MyClaudeConfig) -> None:
    if asyncio.run(_core_ping(config, timeout=1.5)) is not None:
        print(f"running  ({config.host}:{config.port})")
    else:
        print("not running")


# 在后台启动 daemon 并等待 core.ping 就绪，若已在运行则提示并退出
def cmd_core_start(config: MyClaudeConfig) -> None:
    if asyncio.run(_core_ping(config, timeout=1.5)) is not None:
        print(f"already running  ({config.host}:{config.port})")
        return

    proc, log_path = _spawn_core(config)
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            msg = _format_autostart_failure(f"failed to start core (exit {rc})", log_path)
            print(msg, file=sys.stderr)
            sys.exit(1)
        if asyncio.run(_core_ping(config, timeout=1.5)) is not None:
            pid_file = _pid_file(config)
            pid_file.parent.mkdir(parents=True, exist_ok=True)
            pid_file.write_text(str(proc.pid), encoding="utf-8")
            print(f"started  pid={proc.pid}  ({config.host}:{config.port})")
            return
        time.sleep(0.2)

    msg = _format_autostart_failure(
        f"timed out waiting for core ({config.host}:{config.port})",
        log_path,
    )
    print(msg, file=sys.stderr)
    sys.exit(1)


# 停止本地 daemon 并清理 PID 文件（Windows 使用 taskkill 避开 os.kill(pid, 0) 信号歧义）
def cmd_core_stop(config: MyClaudeConfig) -> None:
    pid_file = _pid_file(config)
    if not pid_file.exists():
        print("not running")
        return
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except ValueError:
        pid_file.unlink(missing_ok=True)
        print("not running")
        return

    if sys.platform == "win32":
        res = subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        pid_file.unlink(missing_ok=True)
        if res.returncode == 0:
            print(f"stopped  pid={pid}")
        else:
            print("not running")
        return

    try:
        os.kill(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pid_file.unlink(missing_ok=True)
        print("not running")
        return
    pid_file.unlink(missing_ok=True)
    print(f"stopped  pid={pid}")
