from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from my_claude.core.events.bus import EventBus
from my_claude.core.llm.base import LLMProvider
from my_claude.core.llm.types import LlmResponse


class ConcurrencyLimiter:
    # 初始化全局 + 按用户并发闸门，支持空闲用户信号量自动回收
    def __init__(self, *, max_global: int = 6, max_per_user: int = 2) -> None:
        self._max_global = max(1, max_global)
        self._max_per_user = max(1, max_per_user)
        self._global_sem = asyncio.Semaphore(self._max_global)
        self._user_sems: dict[str, asyncio.Semaphore] = {}
        self._user_refs: dict[str, int] = {}

    # 为指定用户获取并发槽（先占用户槽再占全局槽，释放时自动清理空闲用户槽防止泄漏）
    @asynccontextmanager
    async def acquire(self, user_id: str) -> AsyncIterator[None]:
        sem = self._user_sems.get(user_id)
        if sem is None:
            sem = asyncio.Semaphore(self._max_per_user)
            self._user_sems[user_id] = sem
        self._user_refs[user_id] = self._user_refs.get(user_id, 0) + 1
        try:
            async with sem:
                async with self._global_sem:
                    yield
        finally:
            remaining = self._user_refs.get(user_id, 1) - 1
            if remaining <= 0:
                self._user_refs.pop(user_id, None)
                self._user_sems.pop(user_id, None)
            else:
                self._user_refs[user_id] = remaining

    # 返回当前活跃跟踪的用户数（供监控和测试断言空闲清理）
    def tracked_user_count(self) -> int:
        return len(self._user_sems)


class RateLimitedProvider:
    # 仅包装 LLMProvider.chat 调用以施加并发限流，绝不包裹工具执行或人工审批等待
    def __init__(
        self,
        inner: LLMProvider,
        limiter: ConcurrencyLimiter,
        user_id: str = "local",
    ) -> None:
        self._inner = inner
        self._limiter = limiter
        self._user_id = user_id

    # 在获取并发槽后转发 chat 调用
    async def chat(
        self,
        messages: list[dict[str, object]],
        tool_schemas: list[dict[str, object]],
        bus: EventBus,
        run_id: str,
        *,
        step: int = 0,
        system: str | None = None,
    ) -> LlmResponse:
        async with self._limiter.acquire(self._user_id):
            return await self._inner.chat(
                messages=messages,
                tool_schemas=tool_schemas,
                bus=bus,
                run_id=run_id,
                step=step,
                system=system,
            )
