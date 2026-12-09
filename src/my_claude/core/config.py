from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 7437
_DEFAULT_DATA_DIR = "~/.myclaude"
_DEFAULT_LOG_LEVEL = "INFO"
_DEFAULT_LOG_FILE = "~/.myclaude/logs/core.log"
_DEFAULT_LOG_FORMAT = "text"
_DEFAULT_CONFIG_PATH = "~/.myclaude/config.toml"
_DEFAULT_MAX_STEPS = 20
_DEFAULT_MODEL = "claude-sonnet-4-6"
_DEFAULT_TRACE_FILE = "~/.myclaude/traces/daemon.jsonl"


# 返回当前生效的数据根目录（优先 MYCLAUDE_DATA_DIR，默认 ~/.myclaude）
def get_data_dir() -> Path:
    raw = os.environ.get("MYCLAUDE_DATA_DIR", _DEFAULT_DATA_DIR)
    return Path(raw).expanduser()


@dataclass
class LoggingConfig:
    level: str = _DEFAULT_LOG_LEVEL
    file: str = _DEFAULT_LOG_FILE
    format: str = _DEFAULT_LOG_FORMAT  # "text" | "json"


@dataclass
class AgentConfig:
    max_steps: int = _DEFAULT_MAX_STEPS


@dataclass
class LlmConfig:
    default_model: str = _DEFAULT_MODEL
    router: str = "static"  # "static" | "rule_based" (S4) | "cost_budget" (S6)
    base_url: str | None = None  # 自定义 API 网关地址（留空则沿用 SDK 默认或 ANTHROPIC_BASE_URL）
    max_concurrency: int = 6       # 全局并发上限（M3a 生效）
    per_user_concurrency: int = 2  # 单用户并发上限（M3a 生效）


@dataclass
class AuthConfig:
    enabled: bool = False
    users_file: str = ""
    max_failed_attempts: int = 5
    lockout_s: float = 60.0
    trusted_gateway_secret: str = field(default="", repr=False)


@dataclass
class SandboxConfig:
    mode: str = "local"  # "local" | "remote" | "disabled"
    url: str = ""
    token: str = field(default="", repr=False)
    allow_network: bool = False
    allow_local_in_multitenant: bool = False


@dataclass
class TraceConfig:
    enabled: bool = True
    file: str = _DEFAULT_TRACE_FILE
    include_llm_payload: bool = True  # false 时 LLM 记录只保留摘要


@dataclass
class PermissionConfig:
    timeout_s: float = 60.0  # 审批超时秒数；0 表示不超时


@dataclass
class CompactionConfig:
    auto_threshold: float = 0.0    # 自动压缩阈值（0 表示禁用，推荐手动 /compact）
    tool_result_limit: int = 8_000  # tool_result 截断触发字符数
    tool_result_keep: int = 4_000   # 截断后保留的前缀字符数


@dataclass
class McpServerConfig:
    name: str
    transport: str = "stdio"       # "stdio" | "tcp"
    command: str = ""              # stdio 专用：可执行文件路径
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    host: str = "localhost"        # tcp 专用
    port: int = 3000               # tcp 专用


@dataclass
class McpConfig:
    servers: list[McpServerConfig] = field(default_factory=list)
    allow_stdio_in_multitenant: bool = False


@dataclass
class MyClaudeConfig:
    host: str = _DEFAULT_HOST
    port: int = _DEFAULT_PORT
    data_dir: str = _DEFAULT_DATA_DIR
    workspaces_dir: str = ""
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)
    llm: LlmConfig = field(default_factory=LlmConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    trace: TraceConfig = field(default_factory=TraceConfig)
    permission: PermissionConfig = field(default_factory=PermissionConfig)
    compaction: CompactionConfig = field(default_factory=CompactionConfig)
    mcp: McpConfig = field(default_factory=McpConfig)

    # 返回展开后的数据根目录
    @property
    def data_path(self) -> Path:
        return Path(self.data_dir).expanduser()

    # 返回单机/遗留会话目录
    @property
    def sessions_path(self) -> Path:
        return self.data_path / "sessions"

    # 返回多租户用户数据根目录
    @property
    def users_path(self) -> Path:
        return self.data_path / "users"

    # 返回单机/全局权限策略文件路径
    @property
    def policy_path(self) -> Path:
        return self.data_path / "policy.toml"

    # 返回全局记忆文件路径
    @property
    def context_path(self) -> Path:
        return self.data_path / "context.md"

    # 返回审计日志目录
    @property
    def audit_path(self) -> Path:
        return self.data_path / "audit"

    # 返回认证用户清单文件路径（未显式指定时默认 data_dir/users.toml）
    @property
    def auth_users_path(self) -> Path:
        if self.auth.users_file:
            return Path(self.auth.users_file).expanduser()
        return self.data_path / "users.toml"

    # 返回用户工作区根目录（未显式指定时默认 data_dir/workspaces）
    @property
    def workspaces_path(self) -> Path:
        if self.workspaces_dir:
            return Path(self.workspaces_dir).expanduser()
        return self.data_path / "workspaces"


# 构建并返回运行时配置：默认值 → 全局 TOML → 项目本地 TOML → .env → 系统环境变量（后者优先级最高）
def get_config() -> MyClaudeConfig:
    config = MyClaudeConfig()

    # .env 必须在读取 MYCLAUDE_CONFIG/MYCLAUDE_DATA_DIR 之前加载
    load_dotenv(".env", override=False)

    env_data_dir = os.environ.get("MYCLAUDE_DATA_DIR")
    if env_data_dir:
        config.data_dir = env_data_dir

    # 若显式指定 MYCLAUDE_CONFIG，只读该文件；否则按优先级叠加：数据目录全局 → 项目本地
    explicit = os.environ.get("MYCLAUDE_CONFIG")
    if explicit:
        config_paths = [Path(explicit).expanduser()]
    else:
        global_cfg = Path(config.data_dir).expanduser() / "config.toml"
        config_paths = [
            global_cfg,
            Path(".myclaude/config.toml"),
        ]

    explicit_overrides: set[str] = set()
    for config_path in config_paths:
        if config_path.exists():
            try:
                with open(config_path, "rb") as f:
                    data = tomllib.load(f)
            except tomllib.TOMLDecodeError as e:
                raise SystemExit(f"Config parse error ({config_path}): {e}") from e
            _apply_toml(config, data, explicit_overrides)

    _apply_env(config, explicit_overrides)

    # 若配置了自定义 data_dir 且未显式覆盖 log/trace 文件路径，则自动派生到 data_dir 下
    if config.data_dir != _DEFAULT_DATA_DIR:
        if "logging.file" not in explicit_overrides:
            config.logging.file = str(config.data_path / "logs" / "core.log")
        if "trace.file" not in explicit_overrides:
            config.trace.file = str(config.data_path / "traces" / "daemon.jsonl")

    return config


# 将已解析的 TOML 根表写入 config；未知小节或类型错误时退出进程
def _apply_toml(
    config: MyClaudeConfig,
    data: dict[str, Any],
    explicit_overrides: set[str] | None = None,
) -> None:
    overrides = explicit_overrides if explicit_overrides is not None else set()
    allowed_sections = {
        "core",
        "logging",
        "agent",
        "llm",
        "auth",
        "sandbox",
        "trace",
        "permission",
        "compaction",
        "mcp",
    }
    unknown = set(data.keys()) - allowed_sections
    if unknown:
        raise SystemExit(f"Unknown top-level config keys: {', '.join(sorted(unknown))}")

    if "core" in data:
        core = data["core"]
        if not isinstance(core, dict):
            raise SystemExit("Config error: [core] must be a table")
        unknown_core: set[str] = set(core.keys()) - {"host", "port", "data_dir", "workspaces_dir"}
        if unknown_core:
            raise SystemExit(f"Unknown [core] keys: {', '.join(sorted(unknown_core))}")
        if "host" in core:
            val = core["host"]
            if not isinstance(val, str):
                raise SystemExit("Config error: core.host must be a string")
            config.host = val
        if "port" in core:
            val = core["port"]
            if not isinstance(val, int):
                raise SystemExit("Config error: core.port must be an integer")
            config.port = val
        if "data_dir" in core:
            val = core["data_dir"]
            if not isinstance(val, str) or not val:
                raise SystemExit("Config error: core.data_dir must be a non-empty string")
            config.data_dir = val
        if "workspaces_dir" in core:
            val = core["workspaces_dir"]
            if not isinstance(val, str):
                raise SystemExit("Config error: core.workspaces_dir must be a string")
            config.workspaces_dir = val

    if "logging" in data:
        log = data["logging"]
        if not isinstance(log, dict):
            raise SystemExit("Config error: [logging] must be a table")
        unknown_log: set[str] = set(log.keys()) - {"level", "file", "format"}
        if unknown_log:
            raise SystemExit(f"Unknown [logging] keys: {', '.join(sorted(unknown_log))}")
        for key in ("level", "file", "format"):
            if key in log:
                val = log[key]
                if not isinstance(val, str):
                    raise SystemExit(f"Config error: logging.{key} must be a string")
                setattr(config.logging, key, val)
                if key == "file":
                    overrides.add("logging.file")

    if "agent" in data:
        agent = data["agent"]
        if not isinstance(agent, dict):
            raise SystemExit("Config error: [agent] must be a table")
        unknown_agent: set[str] = set(agent.keys()) - {"max_steps"}
        if unknown_agent:
            raise SystemExit(f"Unknown [agent] keys: {', '.join(sorted(unknown_agent))}")
        if "max_steps" in agent:
            val = agent["max_steps"]
            if not isinstance(val, int) or val <= 0:
                raise SystemExit("Config error: agent.max_steps must be a positive integer")
            config.agent.max_steps = val

    if "llm" in data:
        llm = data["llm"]
        if not isinstance(llm, dict):
            raise SystemExit("Config error: [llm] must be a table")
        unknown_llm: set[str] = set(llm.keys()) - {
            "default_model", "router", "base_url", "max_concurrency", "per_user_concurrency"
        }
        if unknown_llm:
            raise SystemExit(f"Unknown [llm] keys: {', '.join(sorted(unknown_llm))}")
        if "default_model" in llm:
            val = llm["default_model"]
            if not isinstance(val, str):
                raise SystemExit("Config error: llm.default_model must be a string")
            config.llm.default_model = val
        if "router" in llm:
            val = llm["router"]
            if not isinstance(val, str):
                raise SystemExit("Config error: llm.router must be a string")
            config.llm.router = val
        if "base_url" in llm:
            val = llm["base_url"]
            if not isinstance(val, str):
                raise SystemExit("Config error: llm.base_url must be a string")
            config.llm.base_url = val or None
        if "max_concurrency" in llm:
            val = llm["max_concurrency"]
            if not isinstance(val, int) or val <= 0:
                raise SystemExit("Config error: llm.max_concurrency must be a positive integer")
            config.llm.max_concurrency = val
        if "per_user_concurrency" in llm:
            val = llm["per_user_concurrency"]
            if not isinstance(val, int) or val <= 0:
                raise SystemExit(
                    "Config error: llm.per_user_concurrency must be a positive integer"
                )
            config.llm.per_user_concurrency = val

    if "auth" in data:
        auth = data["auth"]
        if not isinstance(auth, dict):
            raise SystemExit("Config error: [auth] must be a table")
        unknown_auth: set[str] = set(auth.keys()) - {
            "enabled",
            "users_file",
            "max_failed_attempts",
            "lockout_s",
            "trusted_gateway_secret",
        }
        if unknown_auth:
            raise SystemExit(f"Unknown [auth] keys: {', '.join(sorted(unknown_auth))}")
        if "enabled" in auth:
            val = auth["enabled"]
            if not isinstance(val, bool):
                raise SystemExit("Config error: auth.enabled must be a boolean")
            config.auth.enabled = val
        if "users_file" in auth:
            val = auth["users_file"]
            if not isinstance(val, str):
                raise SystemExit("Config error: auth.users_file must be a string")
            config.auth.users_file = val
        if "max_failed_attempts" in auth:
            val = auth["max_failed_attempts"]
            if not isinstance(val, int) or val <= 0:
                raise SystemExit("Config error: auth.max_failed_attempts must be positive int")
            config.auth.max_failed_attempts = val
        if "lockout_s" in auth:
            val = auth["lockout_s"]
            if not isinstance(val, (int, float)) or val < 0:
                raise SystemExit("Config error: auth.lockout_s must be a non-negative number")
            config.auth.lockout_s = float(val)
        if "trusted_gateway_secret" in auth:
            val = auth["trusted_gateway_secret"]
            if not isinstance(val, str):
                raise SystemExit("Config error: auth.trusted_gateway_secret must be a string")
            config.auth.trusted_gateway_secret = val

    if "sandbox" in data:
        sb = data["sandbox"]
        if not isinstance(sb, dict):
            raise SystemExit("Config error: [sandbox] must be a table")
        unknown_sb: set[str] = set(sb.keys()) - {
            "mode",
            "url",
            "token",
            "allow_network",
            "allow_local_in_multitenant",
        }
        if unknown_sb:
            raise SystemExit(f"Unknown [sandbox] keys: {', '.join(sorted(unknown_sb))}")
        if "mode" in sb:
            val = sb["mode"]
            if val not in ("local", "remote", "disabled"):
                raise SystemExit("Config error: sandbox.mode must be local, remote, or disabled")
            config.sandbox.mode = val
        if "url" in sb:
            val = sb["url"]
            if not isinstance(val, str):
                raise SystemExit("Config error: sandbox.url must be a string")
            config.sandbox.url = val
        if "token" in sb:
            val = sb["token"]
            if not isinstance(val, str):
                raise SystemExit("Config error: sandbox.token must be a string")
            config.sandbox.token = val
        if "allow_network" in sb:
            val = sb["allow_network"]
            if not isinstance(val, bool):
                raise SystemExit("Config error: sandbox.allow_network must be a boolean")
            config.sandbox.allow_network = val
        if "allow_local_in_multitenant" in sb:
            val = sb["allow_local_in_multitenant"]
            if not isinstance(val, bool):
                raise SystemExit(
                    "Config error: sandbox.allow_local_in_multitenant must be a boolean"
                )
            config.sandbox.allow_local_in_multitenant = val

    if "trace" in data:
        trace = data["trace"]
        if not isinstance(trace, dict):
            raise SystemExit("Config error: [trace] must be a table")
        unknown_trace: set[str] = set(trace.keys()) - {"enabled", "file", "include_llm_payload"}
        if unknown_trace:
            raise SystemExit(f"Unknown [trace] keys: {', '.join(sorted(unknown_trace))}")
        if "enabled" in trace:
            val = trace["enabled"]
            if not isinstance(val, bool):
                raise SystemExit("Config error: trace.enabled must be a boolean")
            config.trace.enabled = val
        if "file" in trace:
            val = trace["file"]
            if not isinstance(val, str):
                raise SystemExit("Config error: trace.file must be a string")
            config.trace.file = val
            overrides.add("trace.file")
        if "include_llm_payload" in trace:
            val = trace["include_llm_payload"]
            if not isinstance(val, bool):
                raise SystemExit("Config error: trace.include_llm_payload must be a boolean")
            config.trace.include_llm_payload = val

    if "permission" in data:
        perm = data["permission"]
        if not isinstance(perm, dict):
            raise SystemExit("Config error: [permission] must be a table")
        unknown_perm: set[str] = set(perm.keys()) - {"timeout_s"}
        if unknown_perm:
            raise SystemExit(f"Unknown [permission] keys: {', '.join(sorted(unknown_perm))}")
        if "timeout_s" in perm:
            val = perm["timeout_s"]
            if not isinstance(val, (int, float)) or val < 0:
                raise SystemExit("Config error: permission.timeout_s must be a non-negative number")
            config.permission.timeout_s = float(val)

    if "compaction" in data:
        comp = data["compaction"]
        if not isinstance(comp, dict):
            raise SystemExit("Config error: [compaction] must be a table")
        allowed_comp = {"auto_threshold", "tool_result_limit", "tool_result_keep"}
        unknown_comp: set[str] = set(comp.keys()) - allowed_comp
        if unknown_comp:
            raise SystemExit(f"Unknown [compaction] keys: {', '.join(sorted(unknown_comp))}")
        if "auto_threshold" in comp:
            val = comp["auto_threshold"]
            if not isinstance(val, (int, float)) or not (0.0 <= val <= 1.0):
                raise SystemExit("Config error: compaction.auto_threshold must be between 0 and 1")
            config.compaction.auto_threshold = float(val)
        if "tool_result_limit" in comp:
            val = comp["tool_result_limit"]
            if not isinstance(val, int) or val <= 0:
                raise SystemExit(
                    "Config error: compaction.tool_result_limit must be a positive integer"
                )
            config.compaction.tool_result_limit = val
        if "tool_result_keep" in comp:
            val = comp["tool_result_keep"]
            if not isinstance(val, int) or val <= 0:
                raise SystemExit(
                    "Config error: compaction.tool_result_keep must be a positive integer"
                )
            config.compaction.tool_result_keep = val

    if "mcp" in data:
        mcp = data["mcp"]
        if not isinstance(mcp, dict):
            raise SystemExit("Config error: [mcp] must be a table")
        unknown_mcp: set[str] = set(mcp.keys()) - {"servers", "allow_stdio_in_multitenant"}
        if unknown_mcp:
            raise SystemExit(f"Unknown [mcp] keys: {', '.join(sorted(unknown_mcp))}")
        if "allow_stdio_in_multitenant" in mcp:
            val = mcp["allow_stdio_in_multitenant"]
            if not isinstance(val, bool):
                raise SystemExit("Config error: mcp.allow_stdio_in_multitenant must be a boolean")
            config.mcp.allow_stdio_in_multitenant = val
        servers_raw = mcp.get("servers", [])
        if not isinstance(servers_raw, list):
            raise SystemExit("Config error: mcp.servers must be an array of tables")
        for i, srv in enumerate(servers_raw):
            if not isinstance(srv, dict):
                raise SystemExit(f"Config error: mcp.servers[{i}] must be a table")
            name = srv.get("name")
            if not isinstance(name, str) or not name:
                raise SystemExit(f"Config error: mcp.servers[{i}].name must be a non-empty string")
            transport = srv.get("transport", "stdio")
            if transport not in ("stdio", "tcp"):
                raise SystemExit(
                    f"Config error: mcp.servers[{i}].transport must be 'stdio' or 'tcp'"
                )
            s = McpServerConfig(name=name, transport=transport)
            if "command" in srv:
                val = srv["command"]
                if not isinstance(val, str):
                    raise SystemExit(f"Config error: mcp.servers[{i}].command must be a string")
                s.command = val
            if "args" in srv:
                val = srv["args"]
                if not isinstance(val, list):
                    raise SystemExit(f"Config error: mcp.servers[{i}].args must be an array")
                s.args = [str(a) for a in val]
            if "env" in srv:
                val = srv["env"]
                if not isinstance(val, dict):
                    raise SystemExit(f"Config error: mcp.servers[{i}].env must be a table")
                s.env = {str(k): str(v) for k, v in val.items()}
            if "host" in srv:
                val = srv["host"]
                if not isinstance(val, str):
                    raise SystemExit(f"Config error: mcp.servers[{i}].host must be a string")
                s.host = val
            if "port" in srv:
                val = srv["port"]
                if not isinstance(val, int):
                    raise SystemExit(f"Config error: mcp.servers[{i}].port must be an integer")
                s.port = val
            config.mcp.servers.append(s)


# 用 MYCLAUDE_* 环境变量覆盖 config 中对应字段（若变量已设置）
def _apply_env(
    config: MyClaudeConfig,
    explicit_overrides: set[str] | None = None,
) -> None:
    overrides = explicit_overrides if explicit_overrides is not None else set()

    host = os.environ.get("MYCLAUDE_HOST")
    if host is not None:
        config.host = host

    port_str = os.environ.get("MYCLAUDE_PORT")
    if port_str is not None:
        try:
            config.port = int(port_str)
        except ValueError:
            raise SystemExit(f"Config error: MYCLAUDE_PORT must be an integer, got: {port_str!r}")

    data_dir = os.environ.get("MYCLAUDE_DATA_DIR")
    if data_dir is not None and data_dir != "":
        config.data_dir = data_dir

    workspaces_dir = os.environ.get("MYCLAUDE_WORKSPACES_DIR")
    if workspaces_dir is not None:
        config.workspaces_dir = workspaces_dir

    log_level = os.environ.get("MYCLAUDE_LOG_LEVEL")
    if log_level is not None:
        config.logging.level = log_level

    log_file = os.environ.get("MYCLAUDE_LOG_FILE")
    if log_file is not None:
        config.logging.file = log_file
        overrides.add("logging.file")

    log_format = os.environ.get("MYCLAUDE_LOG_FORMAT")
    if log_format is not None:
        config.logging.format = log_format

    max_steps_str = os.environ.get("MYCLAUDE_MAX_STEPS")
    if max_steps_str is not None:
        try:
            val = int(max_steps_str)
            if val <= 0:
                raise SystemExit(
                    "Config error: MYCLAUDE_MAX_STEPS must be a positive integer,"
                    f" got: {max_steps_str!r}"
                )
            config.agent.max_steps = val
        except ValueError:
            raise SystemExit(
                f"Config error: MYCLAUDE_MAX_STEPS must be an integer, got: {max_steps_str!r}"
            )

    default_model = os.environ.get("MYCLAUDE_LLM_DEFAULT_MODEL")
    if default_model is not None:
        config.llm.default_model = default_model

    base_url = os.environ.get("MYCLAUDE_LLM_BASE_URL")
    if base_url is not None:
        config.llm.base_url = base_url or None

    max_conc = os.environ.get("MYCLAUDE_LLM_MAX_CONCURRENCY")
    if max_conc is not None:
        try:
            val = int(max_conc)
            if val <= 0:
                raise SystemExit(
                    "Config error: MYCLAUDE_LLM_MAX_CONCURRENCY must be positive,"
                    f" got: {max_conc!r}"
                )
            config.llm.max_concurrency = val
        except ValueError:
            raise SystemExit(
                f"Config error: MYCLAUDE_LLM_MAX_CONCURRENCY must be an integer, got: {max_conc!r}"
            )

    per_user_conc = os.environ.get("MYCLAUDE_LLM_PER_USER_CONCURRENCY")
    if per_user_conc is not None:
        try:
            val = int(per_user_conc)
            if val <= 0:
                raise SystemExit(
                    "Config error: MYCLAUDE_LLM_PER_USER_CONCURRENCY must be positive,"
                    f" got: {per_user_conc!r}"
                )
            config.llm.per_user_concurrency = val
        except ValueError:
            raise SystemExit(
                "Config error: MYCLAUDE_LLM_PER_USER_CONCURRENCY must be an integer,"
                f" got: {per_user_conc!r}"
            )

    auth_enabled = os.environ.get("MYCLAUDE_AUTH_ENABLED")
    if auth_enabled is not None:
        config.auth.enabled = auth_enabled.lower() not in ("0", "false", "no", "")

    auth_users_file = os.environ.get("MYCLAUDE_AUTH_USERS_FILE")
    if auth_users_file is not None:
        config.auth.users_file = auth_users_file

    auth_max_failed = os.environ.get("MYCLAUDE_AUTH_MAX_FAILED_ATTEMPTS")
    if auth_max_failed is not None:
        try:
            val = int(auth_max_failed)
            if val <= 0:
                raise SystemExit(
                    "Config error: MYCLAUDE_AUTH_MAX_FAILED_ATTEMPTS must be positive,"
                    f" got: {auth_max_failed!r}"
                )
            config.auth.max_failed_attempts = val
        except ValueError:
            raise SystemExit(
                "Config error: MYCLAUDE_AUTH_MAX_FAILED_ATTEMPTS must be an integer,"
                f" got: {auth_max_failed!r}"
            )

    auth_lockout = os.environ.get("MYCLAUDE_AUTH_LOCKOUT_S")
    if auth_lockout is not None:
        try:
            lockout_val = float(auth_lockout)
            if lockout_val < 0:
                raise SystemExit(
                    f"Config error: MYCLAUDE_AUTH_LOCKOUT_S must be >= 0, got: {auth_lockout!r}"
                )
            config.auth.lockout_s = lockout_val
        except ValueError:
            raise SystemExit(
                f"Config error: MYCLAUDE_AUTH_LOCKOUT_S must be a number, got: {auth_lockout!r}"
            )

    gw_secret = os.environ.get("MYCLAUDE_TRUSTED_GATEWAY_SECRET")
    if gw_secret is not None:
        config.auth.trusted_gateway_secret = gw_secret

    sb_mode = os.environ.get("MYCLAUDE_SANDBOX_MODE")
    if sb_mode is not None:
        if sb_mode not in ("local", "remote", "disabled"):
            raise SystemExit(
                "Config error: MYCLAUDE_SANDBOX_MODE must be local|remote|disabled,"
                f" got: {sb_mode!r}"
            )
        config.sandbox.mode = sb_mode

    sb_url = os.environ.get("MYCLAUDE_SANDBOX_URL")
    if sb_url is not None:
        config.sandbox.url = sb_url

    sb_token = os.environ.get("MYCLAUDE_SANDBOX_TOKEN")
    if sb_token is not None:
        config.sandbox.token = sb_token

    sb_net = os.environ.get("MYCLAUDE_SANDBOX_ALLOW_NETWORK")
    if sb_net is not None:
        config.sandbox.allow_network = sb_net.lower() in ("1", "true", "yes")

    sb_allow_local = os.environ.get("MYCLAUDE_SANDBOX_ALLOW_LOCAL_IN_MULTITENANT")
    if sb_allow_local is not None:
        config.sandbox.allow_local_in_multitenant = sb_allow_local.lower() in (
            "1",
            "true",
            "yes",
        )

    trace_enabled = os.environ.get("MYCLAUDE_TRACE_ENABLED")
    if trace_enabled is not None:
        config.trace.enabled = trace_enabled.lower() not in ("0", "false", "no")

    trace_file = os.environ.get("MYCLAUDE_TRACE_FILE")
    if trace_file is not None:
        config.trace.file = trace_file
        overrides.add("trace.file")

    trace_payload = os.environ.get("MYCLAUDE_TRACE_INCLUDE_LLM_PAYLOAD")
    if trace_payload is not None:
        config.trace.include_llm_payload = trace_payload.lower() not in ("0", "false", "no")

    perm_timeout = os.environ.get("MYCLAUDE_PERMISSION_TIMEOUT_S")
    if perm_timeout is not None:
        try:
            perm_timeout_val = float(perm_timeout)
            if perm_timeout_val < 0:
                raise SystemExit(
                    "Config error: MYCLAUDE_PERMISSION_TIMEOUT_S must be >= 0,"
                    f" got: {perm_timeout!r}"
                )
            config.permission.timeout_s = perm_timeout_val
        except ValueError:
            raise SystemExit(
                "Config error: MYCLAUDE_PERMISSION_TIMEOUT_S must be a number,"
                f" got: {perm_timeout!r}"
            )

    compact_threshold = os.environ.get("MYCLAUDE_COMPACT_THRESHOLD")
    if compact_threshold is not None:
        try:
            compact_threshold_val = float(compact_threshold)
            if not (0.0 <= compact_threshold_val <= 1.0):
                raise SystemExit(
                    "Config error: MYCLAUDE_COMPACT_THRESHOLD must be between 0 and 1,"
                    f" got: {compact_threshold!r}"
                )
            config.compaction.auto_threshold = compact_threshold_val
        except ValueError:
            raise SystemExit(
                "Config error: MYCLAUDE_COMPACT_THRESHOLD must be a number,"
                f" got: {compact_threshold!r}"
            )

    compact_tool_limit = os.environ.get("MYCLAUDE_COMPACT_TOOL_LIMIT")
    if compact_tool_limit is not None:
        try:
            compact_tool_limit_val = int(compact_tool_limit)
            if compact_tool_limit_val <= 0:
                raise SystemExit(
                    "Config error: MYCLAUDE_COMPACT_TOOL_LIMIT must be a positive integer,"
                    f" got: {compact_tool_limit!r}"
                )
            config.compaction.tool_result_limit = compact_tool_limit_val
        except ValueError:
            raise SystemExit(
                "Config error: MYCLAUDE_COMPACT_TOOL_LIMIT must be an integer,"
                f" got: {compact_tool_limit!r}"
            )

    compact_tool_keep = os.environ.get("MYCLAUDE_COMPACT_TOOL_KEEP")
    if compact_tool_keep is not None:
        try:
            compact_tool_keep_val = int(compact_tool_keep)
            if compact_tool_keep_val <= 0:
                raise SystemExit(
                    "Config error: MYCLAUDE_COMPACT_TOOL_KEEP must be a positive integer,"
                    f" got: {compact_tool_keep!r}"
                )
            config.compaction.tool_result_keep = compact_tool_keep_val
        except ValueError:
            raise SystemExit(
                "Config error: MYCLAUDE_COMPACT_TOOL_KEEP must be an integer,"
                f" got: {compact_tool_keep!r}"
            )

    mcp_allow_stdio = os.environ.get("MYCLAUDE_MCP_ALLOW_STDIO_IN_MULTITENANT")
    if mcp_allow_stdio is not None:
        config.mcp.allow_stdio_in_multitenant = mcp_allow_stdio.lower() in ("1", "true", "yes")
