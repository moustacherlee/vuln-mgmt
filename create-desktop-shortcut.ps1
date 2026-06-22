# 在桌面创建「漏洞管理系统」启动快捷方式
$ErrorActionPreference = "Stop"

$project = "d:\Cursor WorkSpace\漏洞管理"
$bat = Join-Path $project "start-system.bat"
$desktop = [Environment]::GetFolderPath("Desktop")
$lnk = Join-Path $desktop "漏洞管理系统.lnk"

if (-not (Test-Path $bat)) {
    Write-Error "找不到启动脚本: $bat"
}

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($lnk)
$shortcut.TargetPath = $bat
$shortcut.WorkingDirectory = $project
$shortcut.WindowStyle = 1
$shortcut.Description = "一键启动漏洞管理系统（Docker：PostgreSQL + API + 前端）"
$shortcut.IconLocation = "$($env:SystemRoot)\System32\imageres.dll,109"
$shortcut.Save()

Write-Host "桌面快捷方式已创建:"
Write-Host $lnk
