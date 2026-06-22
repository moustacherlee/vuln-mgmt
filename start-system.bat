@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

set "PROJ=%~dp0"
cd /d "%PROJ%"

title 漏洞管理系统 - 启动中

echo ========================================
echo   漏洞管理系统 - 一键启动
echo ========================================
echo.

:: 1) 检查 Docker
docker info >nul 2>&1
if errorlevel 1 (
  echo [提示] Docker 未运行，正在尝试启动 Docker Desktop...
  if exist "%ProgramFiles%\Docker\Docker\Docker Desktop.exe" (
    start "" "%ProgramFiles%\Docker\Docker\Docker Desktop.exe"
  ) else if exist "%LocalAppData%\Docker\Docker Desktop.exe" (
    start "" "%LocalAppData%\Docker\Docker Desktop.exe"
  ) else (
    echo [错误] 未找到 Docker Desktop，请先安装并启动 Docker。
    goto :fail
  )

  set /a WAIT=0
  :wait_docker
  timeout /t 3 /nobreak >nul
  docker info >nul 2>&1 && goto docker_ready
  set /a WAIT+=1
  if !WAIT! lss 40 (
    echo   等待 Docker 就绪... !WAIT!
    goto wait_docker
  )
  echo [错误] Docker 启动超时，请手动打开 Docker Desktop 后重试。
  goto :fail
)
:docker_ready
echo [OK] Docker 已就绪

:: 2) 环境文件
if not exist .env (
  copy /Y .env.example .env >nul
  echo [OK] 已创建 .env 配置文件
)

:: 3) 启动全部服务（数据库 + API/前端）
echo [..] 正在启动数据库与 API 服务...
docker compose -p vuln-mgmt up -d --build
if errorlevel 1 (
  echo [错误] 容器启动失败。
  goto :fail
)

:: 4) 等待 Web 服务可用
echo [..] 等待服务就绪...
set /a TRY=0
:wait_api
powershell -NoProfile -Command "try { $r = Invoke-WebRequest -Uri 'http://localhost:8000/login' -UseBasicParsing -TimeoutSec 3; exit 0 } catch { exit 1 }" >nul 2>&1
if not errorlevel 1 goto api_ready
set /a TRY+=1
if !TRY! lss 30 (
  timeout /t 2 /nobreak >nul
  goto wait_api
)
echo [警告] 服务已启动但页面暂未响应，请稍后手动访问。

:api_ready
echo.
echo ========================================
echo   启动完成
echo   前端: http://localhost:8000
echo   数据库: localhost:5432 （PostgreSQL）
echo   默认账号: admin / admin123
echo ========================================
echo.

start "" "http://localhost:8000/login"
echo 已在浏览器中打开登录页。
echo.
echo 关闭本窗口不影响服务运行。
echo 停止服务: 在项目目录运行 docker compose -p vuln-mgmt down
echo.
timeout /t 8 >nul
exit /b 0

:fail
echo.
pause
exit /b 1
