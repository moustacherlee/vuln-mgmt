@echo off
chcp 65001 >nul
cd /d "%~dp0"

if not exist .env (
  copy .env.example .env
  echo [ok] 已创建 .env，请按需修改密码和 SECRET_KEY
)

docker compose -p vuln-mgmt up -d --build
if errorlevel 1 exit /b 1

echo.
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4"') do (
  set "LAN_IP=%%a"
  goto :got_ip
)
:got_ip
set "LAN_IP=%LAN_IP: =%"
echo ========================================
echo  漏洞管理系统已启动
echo  本机访问: http://localhost:8000
if defined LAN_IP echo  内网访问: http://%LAN_IP%:8000
echo  账号见 .env 中 DEFAULT_ADMIN_USER / DEFAULT_ADMIN_PASSWORD
echo  日志: docker compose -p vuln-mgmt logs -f api
echo ========================================
