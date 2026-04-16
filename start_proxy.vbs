Set WshShell = CreateObject("WScript.Shell")
WshShell.Run "python C:\TrackerProxy\mitm_proxy.py C:\TrackerProxy\proxy-config.json", 0, False
