$e_og = [char]0x0119
$s_ac = [char]0x015B
$z_dt = [char]0x017C

foreach ($k in @(
    "Software\Classes\Directory\shell\BlitzPack2",
    "Software\Classes\Directory\shell\BlitzPack3",
    "Software\Classes\Directory\shell\BlitzMenu",
    "Software\Classes\*\shell\BlitzPack2",
    "Software\Classes\*\shell\BlitzMenu",
    "Software\Classes\.blz",
    "Software\Classes\BlitzArchive"
)) {
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($k, $false)
}

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class BlitzShellNotifyUninstall {
    [DllImport("shell32.dll")]
    public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
"@ -ErrorAction SilentlyContinue
[BlitzShellNotifyUninstall]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)

Write-Host "Usuni${e_og}to wpisy BLITZ z menu Windows i od${s_ac}wie${z_dt}ono ikony." -ForegroundColor Yellow
