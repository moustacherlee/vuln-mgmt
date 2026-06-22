"""Create desktop shortcut for vuln management system."""
from __future__ import annotations

import subprocess
from pathlib import Path

PROJECT = Path(r"d:\Cursor WorkSpace\漏洞管理")
BAT = PROJECT / "start-system.bat"
DESKTOP = Path.home() / "Desktop"
LNK = DESKTOP / "漏洞管理系统.lnk"
PS1 = PROJECT / "_create_shortcut.ps1"

PS1.write_text(
    f"""$shell = New-Object -ComObject WScript.Shell
$sc = $shell.CreateShortcut('{LNK}')
$sc.TargetPath = '{BAT}'
$sc.WorkingDirectory = '{PROJECT}'
$sc.WindowStyle = 1
$sc.Description = 'Vuln Management System'
$sc.IconLocation = "$($env:SystemRoot)\\System32\\imageres.dll,109"
$sc.Save()
Write-Output $sc.FullName
""",
    encoding="utf-8-sig",
)

result = subprocess.run(
    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PS1)],
    capture_output=True,
    text=True,
    encoding="utf-8",
    errors="replace",
)
PS1.unlink(missing_ok=True)

if result.returncode != 0:
    raise SystemExit(result.returncode)
if LNK.exists():
    print("OK")
else:
    print("FAILED")
    raise SystemExit(1)
