# 漏洞管理系统 v2

面向 6～10 人团队、百万级历史数据的漏洞台账系统。

## Docker 本地测试（推荐）

### 1. 准备环境

安装 [Docker Desktop](https://www.docker.com/products/docker-desktop/)，确保 `docker compose` 可用。

### 2. 一键启动

```powershell
cd "d:\Cursor WorkSpace\漏洞管理"
copy .env.example .env
docker compose up -d --build
```

### 3. 访问

- 地址：http://localhost:8000
- 默认账号：`admin` / `admin123`（在 `.env` 中修改）

### 4. 常用命令

```powershell
# 查看日志
docker compose logs -f api

# 停止
docker compose down

# 停止并删除数据库（清空所有数据）
docker compose down -v

# 重建镜像
docker compose up -d --build
```

## 架构（Docker 模式）

```
浏览器 → api:8000 (FastAPI)
              ↓
         db:5432 (PostgreSQL 16)
              ↓
    持久卷 vuln-mgmt-pgdata（数据）
    持久卷 vuln-mgmt-uploads（上传文件）
```

| 组件 | 说明 |
|------|------|
| `db` | PostgreSQL，数据存在 Docker 卷 `vuln-mgmt-pgdata` |
| `api` | FastAPI 应用，等待 DB 健康检查后启动 |
| `.env` | 统一配置，迁移环境时复制此文件并改密码/密钥 |

## 环境迁移

迁移到新机器时，带走三样东西：

1. **项目代码**（或镜像 `docker compose build` 重建）
2. **`.env`**（按新环境改 `SECRET_KEY`、密码）
3. **PostgreSQL 数据**（二选一）：
   - 简单：在新机器重新导入 Excel
   - 完整：备份/恢复 Docker 卷

```powershell
# 备份数据库（在旧机器）
docker compose exec db pg_dump -U vuln vuln_mgmt > backup.sql

# 恢复（在新机器 compose up 之后）
Get-Content backup.sql | docker compose exec -T db psql -U vuln vuln_mgmt
```

## 本地开发（不用 Docker）

需要本机安装 PostgreSQL，并设置 `DATABASE_URL` 环境变量：

```powershell
$env:DATABASE_URL = "postgresql+psycopg2://vuln:vuln123@localhost:5432/vuln_mgmt"
pip install -r requirements.txt
python run.py
```

## 角色权限

| 角色 | 权限 |
|------|------|
| admin | 全部 + 删除 |
| editor | 导入、新增、编辑 |
| viewer | 只读、筛选 |

## 核心特性

- 默认 **待处理** 视图（活跃漏洞），历史单独查看
- 异步 Excel 导入 + SQL 批量比对
- JWT 登录 + 操作审计
- 多条件连锁筛选
