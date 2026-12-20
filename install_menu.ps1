$o_ac = [char]0x00F3
$z_dt = [char]0x017C

$shellScript = Join-Path $PSScriptRoot "blitz_shell.ps1"
$gui = Join-Path $PSScriptRoot "blitz-gui.exe"
if (-not (Test-Path $gui)) {
    $gui = Join-Path $PSScriptRoot "target\release\blitz-gui.exe"
}
if (-not (Test-Path $gui)) {
    Write-Host "Nie znaleziono blitz-gui.exe (sprawdzono obok skryptu oraz w target\release)." -ForegroundColor Red
    exit 1
}
if (-not (Test-Path $shellScript)) {
    Write-Host "Nie znaleziono skryptu blitz_shell.ps1 obok install_menu.ps1." -ForegroundColor Red
    exit 1
}

function Remove-RegTree($SubKey) {
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($SubKey, $false)
}

function Set-RegStr($SubKey, $Name, $Value) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($SubKey)
    try {
        $k.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String)
    } finally {
        $k.Dispose()
    }
}

function Set-RegDword($SubKey, $Name, [int]$Value) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($SubKey)
    try {
        $k.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::DWord)
    } finally {
        $k.Dispose()
    }
}

function Add-SubItem($ParentKey, $SubName, $Label, $Command, [string]$Icon = "", [bool]$SeparatorBefore = $false) {
    $itemKey = "$ParentKey\shell\$SubName"
    Set-RegStr $itemKey "MUIVerb" $Label
    if ($Icon -ne "") {
        Set-RegStr $itemKey "Icon" $Icon
    }
    if ($SeparatorBefore) {
        Set-RegDword $itemKey "CommandFlags" 0x20
    }
    Set-RegStr "$itemKey\command" "" $Command
}

function Add-PackCascade($ParentKey, [string]$AppliesTo = "") {
    Set-RegStr $ParentKey "MUIVerb" "BLITZ"
    Set-RegStr $ParentKey "Icon" "$gui,0"
    Set-RegStr $ParentKey "SubCommands" ""
    if ($AppliesTo -ne "") {
        Set-RegStr $ParentKey "AppliesTo" $AppliesTo
    }

    $psBase = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$shellScript`""
    Add-SubItem $ParentKey "01_gui"   "Dodaj do archiwum..."          "`"$gui`" `"%1`""             "$gui,0" $false
    Add-SubItem $ParentKey "02_pack2" "Spakuj szybko (.blz)"          "$psBase pack2 `"%1`""        "$gui,1" $true
    Add-SubItem $ParentKey "03_pack3" "Spakuj (wysoka kompresja)"     "$psBase pack3 `"%1`""        "$gui,1" $false
    Add-SubItem $ParentKey "04_pack4" "Spakuj (maksymalna kompresja)" "$psBase pack4 `"%1`""        "$gui,1" $false
}

# 1. Posprzataj ewentualne stare plaskie wpisy i poprzednie podmenu
foreach ($old in @(
    "Software\Classes\Directory\shell\BlitzPack2",
    "Software\Classes\Directory\shell\BlitzPack3",
    "Software\Classes\Directory\shell\BlitzMenu",
    "Software\Classes\*\shell\BlitzPack2",
    "Software\Classes\*\shell\BlitzMenu",
    "Software\Classes\BlitzArchive\shell\BlitzUnpack",
    "Software\Classes\BlitzArchive\shell\BlitzMenu"
)) {
    Remove-RegTree $old
}

# 2. Rozwijane menu BLITZ > dla folderow oraz zwyklych plikow (z wykluczeniem .blz)
Add-PackCascade "Software\Classes\Directory\shell\BlitzMenu"
Add-PackCascade "Software\Classes\*\shell\BlitzMenu" "NOT System.FileExtension:=.blz"

# 3. Skojarzenie plikow .blz + ikona archiwum + dwuklik -> GUI
Set-RegStr "Software\Classes\.blz" "" "BlitzArchive"
Set-RegStr "Software\Classes\BlitzArchive" "" "Archiwum BLITZ (.blz)"
Set-RegStr "Software\Classes\BlitzArchive\DefaultIcon" "" "$gui,1"

Set-RegStr "Software\Classes\BlitzArchive\shell\open" "" "Otw${o_ac}rz w BLITZ"
Set-RegStr "Software\Classes\BlitzArchive\shell\open\command" "" "`"$gui`" `"%1`""

# 4. Rozwijane menu BLITZ > dla archiwow .blz
$arcMenu = "Software\Classes\BlitzArchive\shell\BlitzMenu"
Set-RegStr $arcMenu "MUIVerb" "BLITZ"
Set-RegStr $arcMenu "Icon" "$gui,0"
Set-RegStr $arcMenu "SubCommands" ""

$psBase = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$shellScript`""
Add-SubItem $arcMenu "01_open"        "Otw${o_ac}rz w BLITZ"      "`"$gui`" `"%1`""             "$gui,0" $false
Add-SubItem $arcMenu "02_unpack_sub"  "Rozpakuj do podfolderu"    "$psBase unpack `"%1`""       "$gui,1" $true
Add-SubItem $arcMenu "03_unpack_here" "Rozpakuj tutaj"            "$psBase unpack_here `"%1`""  "$gui,1" $false

# 5. Odswiez cache ikon Eksploratora Windows
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class BlitzShellNotify {
    [DllImport("shell32.dll")]
    public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
"@ -ErrorAction SilentlyContinue
[BlitzShellNotify]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)

Write-Host "Zainstalowano rozwijane menu BLITZ > oraz skojarzenie plik${o_ac}w .blz." -ForegroundColor Green
Write-Host "U${z_dt}ywana aplikacja: $gui" -ForegroundColor DarkGray
