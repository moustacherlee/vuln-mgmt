# -*- coding: utf-8 -*-
"""平台注册表：管理所有已安装的扫描平台适配器。

新增平台时在此文件末尾调用 register() 即可：
    from app.platforms.your_platform import YourPlatform
    registry.register(YourPlatform())

使用：
    from app.platforms import registry
    platform = registry.get("aliyun_security_center")
"""
from __future__ import annotations

from app.platforms.base import BasePlatform
from app.platforms.aliyun_security_center import AliyunSecurityCenterPlatform
from app.platforms.wiz_findings import WizFindingsPlatform
from app.platforms.wiz_issue import WizIssuePlatform
from app.platforms.r7 import Rapid7Platform


class PlatformRegistry:
    """平台注册表（单例）。"""

    def __init__(self):
        self._platforms: dict[str, BasePlatform] = {}

    def register(self, platform: BasePlatform) -> None:
        """注册一个平台适配器。"""
        pid = platform.platform_id
        if pid in self._platforms:
            raise ValueError(f"平台 '{pid}' 已注册")
        self._platforms[pid] = platform

    def get(self, platform_id: str) -> BasePlatform | None:
        """按 ID 获取平台适配器。"""
        return self._platforms.get(platform_id)

    def list_all(self) -> list[BasePlatform]:
        """返回所有已注册平台（按名称排序）。"""
        return sorted(self._platforms.values(), key=lambda p: p.platform_name)

    def detect(self, headers: list[str]) -> BasePlatform | None:
        """根据 Excel 表头自动检测所属平台。

        返回第一个 detect() 成功的平台；都不匹配则返回 None。
        """
        for platform in self.list_all():
            if platform.detect(headers):
                return platform
        return None

    @property
    def choices(self) -> list[dict[str, str]]:
        """返回 [(platform_id, platform_name), ...] 供前端下拉。"""
        return [{"id": p.platform_id, "name": p.platform_name} for p in self.list_all()]

    def __iter__(self):
        return iter(self._platforms.values())

    def __len__(self):
        return len(self._platforms)


# ── 全局单例 ──────────────────────────────────────────────────────
registry = PlatformRegistry()

# ── 注册内置平台 ──────────────────────────────────────────────────
# ↓ 后续新增平台在此下方添加 ↓
registry.register(AliyunSecurityCenterPlatform())
registry.register(WizFindingsPlatform())
registry.register(WizIssuePlatform())
registry.register(Rapid7Platform())
