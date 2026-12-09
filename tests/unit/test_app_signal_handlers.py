from __future__ import annotations

import asyncio

from my_claude.core.app import _install_signal_handlers


# 功能：验证 SIGINT/SIGTERM 处理器安装在所有平台都能成功（回归测试）
# 设计：Windows 的 asyncio 循环未实现 add_signal_handler，直接调用会在启动即抛
# NotImplementedError 导致 myclaude-core 崩溃；此用例固定该行为必须可用
async def test_install_signal_handlers_supported_on_all_platforms() -> None:
    shutdown = asyncio.Event()

    _install_signal_handlers(shutdown)  # 不应抛 NotImplementedError

    assert not shutdown.is_set()
