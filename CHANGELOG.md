# 漏洞管理系统 v2.2 — 平台模块化版

## 与原始版 (v2) 的区别

### v2.2 新增：平台模块化架构

将漏洞扫描平台的特有逻辑（Excel 解析、列名映射、身份指纹算法）抽象为插件式适配器，
**阿里云安全中心**作为首个内置模块。新增平台只需实现 `BasePlatform` 并注册即可。

### v2.1 改进：导出限制优化

详见下方 v2.1 部分。

---

## 平台模块化架构

### 新增文件

| 文件 | 说明 |
|------|------|
| `app/platforms/__init__.py` | 平台注册表（`PlatformRegistry`），管理所有适配器 |
| `app/platforms/base.py` | 抽象基类（`BasePlatform`），定义平台适配器接口 |
| `app/platforms/aliyun_security_center.py` | 阿里云安全中心适配器（首发模块） |

### 修改文件

| 文件 | 改动 |
|------|------|
| `app/models.py` | `ManagedSystem` 新增 `platform_slug` 字段 |
| `app/database.py` | 新增 `platform_slug` 列的自动迁移 |
| `app/schemas.py` | `SystemOut` 新增 `platform_slug` / `platform_name`；新增 `PlatformChoice` |
| `app/main.py` | 新增 `GET /api/platforms` 端点；`init_system` 接受 `platform_slug` 参数 |
| `app/services/system_service.py` | `init_system_from_file` 和 `system_to_dict` 支持平台 |
| `app/services/system_import_service.py` | 扫描导入改用平台适配器解析和映射 |
| `static/index.html` | 初始化对话框新增平台下拉选择；系统栏显示平台标识 |
| `static/app.js` | 加载平台列表；初始化时传递平台参数；显示平台徽章 |
| `static/style.css` | 新增 `.platform-badge` 样式 |

### 如何新增平台模块

在 `app/platforms/` 下创建新文件，继承 `BasePlatform` 并实现以下方法：

```python
# app/platforms/tencent_cloud.py
from app.platforms.base import BasePlatform

class TencentCloudPlatform(BasePlatform):
    @property
    def platform_id(self) -> str:
        return "tencent_cloud"

    @property
    def platform_name(self) -> str:
        return "腾讯云安全中心"

    @property
    def field_labels(self) -> dict[str, list[str]]:
        return {
            "source_vuln_id": ["漏洞ID", "风险ID"],
            "vuln_name": ["漏洞名称", "风险名称"],
            # ... 按腾讯云实际列名填写
        }

    def detect(self, headers: list[str]) -> bool:
        clean = {h.strip() for h in headers}
        return "风险ID" in clean

    def compute_identity_key(self, record: dict) -> str:
        # 腾讯云的同一漏洞判定逻辑
        ...

    def parse_excel(self, content: bytes) -> list[dict]:
        # 腾讯云的 Excel 解析逻辑
        ...
```

然后在 `app/platforms/__init__.py` 底部注册：

```python
from app.platforms.tencent_cloud import TencentCloudPlatform
registry.register(TencentCloudPlatform())
```

---

## v2.1 导出限制优化

### 核心改进

1. **上限不再硬编码 5 万**
   - 环境变量 `EXPORT_MAX_ROWS` 控制，默认 `0`（不限制）
   - 超出上限时后端返回友好错误

2. **流式写出，内存恒定**
   - 旧：pandas DataFrame 一次性构建 → 内存随行数线性增长
   - 新：openpyxl `write_only=True` + 数据库分块（每批 5000 行），内存恒定 ~50MB

3. **导出前实时预览行数**
   - 打开导出对话框时自动查询匹配行数
   - 颜色提示：绿色=安全、黄色=数据量较大、红色=超出上限

4. **大数量确认弹窗 + 进度指示**

### 改动文件

| 文件 | 改动说明 |
|------|---------|
| `app/config.py` | 新增 `EXPORT_MAX_ROWS`（默认 0）、`EXPORT_CHUNK_SIZE`、`EXPORT_WARN_THRESHOLD` |
| `app/services/export_service.py` | **核心重写**：openpyxl write_only 流式写出；分块 DB 读取；新增 `count_matching_rows()` |
| `app/main.py` | 新增 `GET /api/systems/{slug}/export-count` 端点 |
| `static/index.html` | 动态行数显示 + 进度条组件 |
| `static/app.js` | `fetchExportCount()`、`renderExportCountHint()`、`showExportProgress()` |
| `static/style.css` | 导出进度条、计数提示样式 |
| `.env.example` | 导出配置项说明 |

---

## Docker 容器命名

为避免与旧版冲突，容器名和端口均已替换：

| 配置 | 值 |
|------|-----|
| Compose 项目名 | `vuln-mgmt-v2` |
| DB 容器 | `vuln-mgmt-v2-db` (端口 5433) |
| API 容器 | `vuln-mgmt-v2-api` (端口 8001) |
| 数据卷 | `vuln-mgmt-v2-pgdata` |

---

## 向后兼容

- 数据库 schema 自动迁移（新增 `platform_slug` 列）
- 所有 API 端点兼容
- 未绑定平台的旧系统不受影响
- Docker 部署方式不变
