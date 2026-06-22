# -*- coding: utf-8 -*-
"""Redis 缓存层 — 可选依赖，Redis 不可用时自动降级为 no-op。

用法：
    from app.cache import cache

    # 读取
    data = cache.get("filter_options:active")
    if data is not None:
        return data

    # 写入（带 TTL）
    result = compute_expensive()
    cache.set("filter_options:active", result, ttl=300)

    # 失效（按前缀批量删除）
    cache.delete_pattern("filter_options:*")
"""
from __future__ import annotations

import json
import os
from typing import Any


class _NoOpRedis:
    """Redis 不可用时的空实现。"""

    def get(self, key: str) -> Any | None:
        return None

    def set(self, key: str, value: Any, ttl: int = 300) -> None:
        pass

    def delete(self, key: str) -> None:
        pass

    def delete_pattern(self, pattern: str) -> None:
        pass

    @property
    def available(self) -> bool:
        return False


class _RedisCache:
    """真实的 Redis 缓存实现。"""

    def __init__(self, url: str):
        import redis
        self._client = redis.Redis.from_url(
            url,
            socket_connect_timeout=2,
            socket_timeout=2,
            decode_responses=True,
        )
        self._available = False
        try:
            self._client.ping()
            self._available = True
        except Exception:
            pass

    @property
    def available(self) -> bool:
        return self._available

    def get(self, key: str) -> Any | None:
        if not self._available:
            return None
        try:
            raw = self._client.get(key)
            if raw is None:
                return None
            return json.loads(raw)
        except Exception:
            return None

    def set(self, key: str, value: Any, ttl: int = 300) -> None:
        if not self._available:
            return
        try:
            self._client.setex(key, ttl, json.dumps(value, ensure_ascii=False, default=str))
        except Exception:
            pass

    def delete(self, key: str) -> None:
        if not self._available:
            return
        try:
            self._client.delete(key)
        except Exception:
            pass

    def delete_pattern(self, pattern: str) -> None:
        """按通配符 pattern 批量删除键。"""
        if not self._available:
            return
        try:
            keys = list(self._client.scan_iter(match=pattern, count=100))
            if keys:
                self._client.delete(*keys)
        except Exception:
            pass


# ── 模块级单例 ──────────────────────────────────────────────────

_cache: _NoOpRedis | _RedisCache | None = None


def _init_cache() -> _NoOpRedis | _RedisCache:
    url = os.getenv("REDIS_URL", "").strip()
    if not url:
        return _NoOpRedis()
    try:
        c = _RedisCache(url)
        if c.available:
            return c
    except Exception:
        pass
    return _NoOpRedis()


def get_cache() -> _NoOpRedis | _RedisCache:
    global _cache
    if _cache is None:
        _cache = _init_cache()
    return _cache


# 便捷别名
cache = get_cache()
