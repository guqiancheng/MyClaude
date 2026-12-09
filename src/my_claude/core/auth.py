from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import stat
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from my_claude.core.bus.envelope import RATE_LIMITED, UNAUTHORIZED, HandlerError

logger = logging.getLogger(__name__)

Role = Literal["user", "admin"]

_HASH_PREFIX = "sha256:"
_HEX_LEN = 64


@dataclass(frozen=True)
class UserIdentity:
    user_id: str
    role: Role = "user"

    # 判断当前身份是否具备管理员权限
    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


LOCAL_ADMIN = UserIdentity(user_id="local", role="admin")


# 计算令牌的 SHA-256 存储哈希（带 sha256: 前缀）
def hash_token(token: str) -> str:
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return f"{_HASH_PREFIX}{digest}"


# 生成 256-bit 高熵随机访问令牌
def generate_token() -> str:
    return f"myclaude_tk_{secrets.token_hex(32)}"


# 校验令牌哈希字符串格式是否为合法的 sha256:<64位十六进制>
def _validate_token_hash(value: str, user_id: str) -> str:
    if not value.startswith(_HASH_PREFIX):
        raise ValueError(
            f"user '{user_id}': token hash must start with '{_HASH_PREFIX}' "
            "(plaintext tokens are forbidden)"
        )
    hex_part = value[len(_HASH_PREFIX) :]
    if len(hex_part) != _HEX_LEN or any(c not in "0123456789abcdefABCDEF" for c in hex_part):
        raise ValueError(f"user '{user_id}': invalid sha256 token hash length or characters")
    return f"{_HASH_PREFIX}{hex_part.lower()}"


@dataclass(frozen=True)
class UserRecord:
    user_id: str
    role: Role
    token_hashes: tuple[str, ...]
    revoked: bool = False


class AuthManager:
    # 初始化认证管理器，持有用户记录及登录失败限速参数
    def __init__(
        self,
        users: list[UserRecord],
        *,
        max_failed_attempts: int = 5,
        lockout_s: float = 60.0,
    ) -> None:
        self._users: dict[str, UserRecord] = {u.user_id: u for u in users}
        self._max_failed_attempts = max(1, max_failed_attempts)
        self._lockout_s = max(0.0, lockout_s)
        # client_key -> 失败尝试时间戳列表
        self._failures: dict[str, list[float]] = {}

    # 从 users.toml 加载用户与令牌哈希配置（支持轮换多哈希与吊销标记）
    @classmethod
    def from_toml(
        cls,
        path: Path,
        *,
        max_failed_attempts: int = 5,
        lockout_s: float = 60.0,
    ) -> AuthManager:
        resolved = path.expanduser()
        if not resolved.exists():
            raise SystemExit(f"Auth users file not found: {resolved}")

        _warn_insecure_permissions(resolved)

        try:
            with open(resolved, "rb") as f:
                data = tomllib.load(f)
        except tomllib.TOMLDecodeError as exc:
            raise SystemExit(f"Auth users file parse error ({resolved}): {exc}") from exc

        raw_users = data.get("users")
        if not isinstance(raw_users, list):
            raise SystemExit(f"Auth users file error ({resolved}): [[users]] list is required")

        records: list[UserRecord] = []
        seen_ids: set[str] = set()
        for idx, item in enumerate(raw_users):
            if not isinstance(item, dict):
                raise SystemExit(f"Auth users file error: users[{idx}] must be a table")
            uid = item.get("id")
            if not isinstance(uid, str) or not uid or "/" in uid or "\\" in uid or ".." in uid:
                raise SystemExit(f"Auth users file error: invalid users[{idx}].id")
            if uid in seen_ids:
                raise SystemExit(f"Auth users file error: duplicate user id '{uid}'")
            seen_ids.add(uid)

            role_raw = item.get("role", "user")
            if role_raw not in ("user", "admin"):
                raise SystemExit(
                    f"Auth users file error: users[{idx}].role must be 'user' or 'admin'"
                )
            role: Role = role_raw

            revoked = bool(item.get("revoked", False))

            hashes_raw: list[str] = []
            if "token_hash" in item:
                th = item["token_hash"]
                if not isinstance(th, str):
                    raise SystemExit(f"Auth users file error: users[{idx}].token_hash must be str")
                hashes_raw.append(th)
            if "token_hashes" in item:
                ths = item["token_hashes"]
                if not isinstance(ths, list) or not all(isinstance(x, str) for x in ths):
                    raise SystemExit(
                        f"Auth users file error: users[{idx}].token_hashes must be list[str]"
                    )
                hashes_raw.extend(ths)

            if not hashes_raw and not revoked:
                raise SystemExit(
                    f"Auth users file error: user '{uid}' must define token_hash or token_hashes"
                )

            try:
                validated = tuple(_validate_token_hash(h, uid) for h in hashes_raw)
            except ValueError as exc:
                raise SystemExit(f"Auth users file error: {exc}") from exc

            records.append(
                UserRecord(user_id=uid, role=role, token_hashes=validated, revoked=revoked)
            )

        return cls(records, max_failed_attempts=max_failed_attempts, lockout_s=lockout_s)

    # 校验令牌并返回用户身份；失败时记录频控，超限直接拒绝
    def authenticate(self, token: str, *, client_key: str = "default") -> UserIdentity:
        now = time.monotonic()
        self._check_rate_limit(client_key, now)

        if not token:
            self._record_failure(client_key, now)
            raise HandlerError(UNAUTHORIZED, "invalid credentials")

        candidate_hash = hash_token(token)
        matched: UserIdentity | None = None

        # 遍历全部记录保持恒定时间比对，避免提前退出泄露用户分布
        for rec in self._users.values():
            if rec.revoked:
                continue
            for expected in rec.token_hashes:
                if hmac.compare_digest(candidate_hash, expected):
                    matched = UserIdentity(user_id=rec.user_id, role=rec.role)

        if matched is None:
            self._record_failure(client_key, now)
            raise HandlerError(UNAUTHORIZED, "invalid credentials")

        self._failures.pop(client_key, None)
        return matched

    # 检查指定客户端在锁定窗口内的失败次数是否已达上限
    def _check_rate_limit(self, client_key: str, now: float) -> None:
        if self._lockout_s <= 0:
            return
        attempts = self._failures.get(client_key)
        if not attempts:
            return
        cutoff = now - self._lockout_s
        recent = [ts for ts in attempts if ts >= cutoff]
        if recent:
            self._failures[client_key] = recent
        else:
            self._failures.pop(client_key, None)
            return
        if len(recent) >= self._max_failed_attempts:
            raise HandlerError(RATE_LIMITED, "too many failed login attempts, retry later")

    # 记录一次失败登录时间戳
    def _record_failure(self, client_key: str, now: float) -> None:
        if self._lockout_s <= 0:
            return
        cutoff = now - self._lockout_s
        recent = [ts for ts in self._failures.get(client_key, []) if ts >= cutoff]
        recent.append(now)
        self._failures[client_key] = recent

    # 返回已注册的非吊销用户数（供启动日志使用）
    def active_user_count(self) -> int:
        return sum(1 for u in self._users.values() if not u.revoked)


# 在 POSIX 系统上检查凭证文件权限，过宽时记录警告
def _warn_insecure_permissions(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            logger.warning(
                "auth users file %s has overly permissive mode %o; recommend chmod 600",
                path,
                mode,
            )
    except OSError:
        pass
