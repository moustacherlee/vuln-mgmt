Set WshShell = CreateObject("WScript.Shell")
Set sc = WshShell.CreateShortcut(WshShell.SpecialFolders("Desktop") & "\漏洞管理系统.lnk")
sc.TargetPath = "d:\Cursor WorkSpace\漏洞管理\start-system.bat"
sc.WorkingDirectory = "d:\Cursor WorkSpace\漏洞管理"
sc.WindowStyle = 1
sc.Description = "一键启动漏洞管理系统（Docker：PostgreSQL + API + 前端）"
sc.IconLocation = WshShell.ExpandEnvironmentStrings("%SystemRoot%") & "\System32\imageres.dll,109"
sc.Save
WScript.Echo "OK: " & sc.FullName
