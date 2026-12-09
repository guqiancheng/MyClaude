from __future__ import annotations

import os
from pathlib import Path

_POSIX_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "TMPDIR",
)

_WINDOWS_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "PATHEXT",
    "TEMP",
    "TMP",
    "OS",
    "NUMBER_OF_PROCESSORS",
)

_BLOCKED_ENV_PREFIXES: tuple[str, ...] = (
    "ANTHROPIC_",
    "MYCLAUDE_",
    "OPENAI_",
    "AWS_",
)

_BLOCKED_ENV_EXACT: frozenset[str] = frozenset(
    {
        "SSH_AUTH_SOCK",
        "PYTHONPATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "NODE_OPTIONS",
    }
)


# 校验并创建指定用户的专属工作区目录（防 user_id 路径注入）
def ensure_user_workspace(workspaces_root: Path, user_id: str) -> Path:
    if not user_id or "/" in user_id or "\\" in user_id or ".." in user_id or user_id in (".",):
        raise PermissionError(f"invalid user_id for workspace: {user_id!r}")
    root = workspaces_root.expanduser().resolve()
    target = (root / user_id).resolve()
    if not target.is_relative_to(root):
        raise PermissionError(f"workspace escapes root: {user_id!r}")
    target.mkdir(parents=True, exist_ok=True)
    return target


# 将用户传入路径限定在 workspace_root 内解析，统一封死绝对路径、.. 穿越、盘符与软链接逃逸
def resolve_in_workspace(workspace_root: Path, user_path: str) -> Path:
    if not user_path:
        raise PermissionError("empty path is not allowed")

    raw = Path(user_path)
    # 显式拒绝 POSIX 绝对路径、Windows 盘符/UNC 路径以及显式 ..
    if raw.is_absolute() or raw.drive or user_path.startswith(("/", "\\")):
        raise PermissionError(f"absolute path not allowed outside workspace: {user_path}")

    root_resolved = workspace_root.expanduser().resolve()
    candidate = (root_resolved / raw).resolve(strict=False)

    # 逐级解析（strict=False 会跟随已存在父级目录中的符号链接），最终必须仍在工作区内
    if not candidate.is_relative_to(root_resolved):
        raise PermissionError(f"path escapes workspace boundary: {user_path}")

    return candidate


# 判断环境变量名是否属于禁止透传给子进程的高敏或注入类键
def _is_blocked_env_key(key: str) -> bool:
    upper = key.upper()
    if upper in _BLOCKED_ENV_EXACT:
        return True
    return any(upper.startswith(prefix) for prefix in _BLOCKED_ENV_PREFIXES)


# 按白名单构造净化后的子进程环境变量，彻底剥离 API Key/Token/注入变量并将 HOME 指向工作区
def build_sanitized_env(
    workspace_root: Path | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    allowlist = _WINDOWS_ENV_ALLOWLIST if os.name == "nt" else _POSIX_ENV_ALLOWLIST
    env: dict[str, str] = {}
    for key in allowlist:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    if os.name != "nt" and "PATH" not in env:
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    if "LANG" not in env and os.name != "nt":
        env["LANG"] = "C.UTF-8"

    if workspace_root is not None:
        ws_str = str(workspace_root.expanduser().resolve())
        env["HOME"] = ws_str
        if os.name == "nt":
            env["USERPROFILE"] = ws_str

    if extra:
        for k, v in extra.items():
            if not _is_blocked_env_key(k):
                env[k] = v

    return env
