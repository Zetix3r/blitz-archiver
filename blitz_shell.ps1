param(
    [string]$Action,
    [string]$Target
)
$a_og = [char]0x0105
$c_ac = [char]0x0107
$e_og = [char]0x0119
$l_st = [char]0x0142
$n_ac = [char]0x0144
$o_ac = [char]0x00F3
$s_ac = [char]0x015B
$z_dt = [char]0x017C

$exe = Join-Path $PSScriptRoot "blitz.exe"
if (-not (Test-Path $exe)) {
    $exe = Join-Path $PSScriptRoot "target\release\blitz.exe"
}
if (-not (Test-Path $exe)) {
    Write-Host "Nie znaleziono blitz.exe!" -ForegroundColor Red
    Read-Host "Naci${s_ac}nij Enter, aby zamkn${a_og}${c_ac} okno"
    exit 1
}

Write-Host "=== BLITZ v1.0.0 ===" -ForegroundColor Cyan

if ($Action -eq "pack2") {
    $out = $Target.TrimEnd('\') + ".blz"
    & $exe pack $Target $out -l 2
} elseif ($Action -eq "pack3") {
    $out = $Target.TrimEnd('\') + ".blz"
    & $exe pack $Target $out -l 3
} elseif ($Action -eq "pack4") {
    $out = $Target.TrimEnd('\') + ".blz"
    & $exe pack $Target $out -l 4
} elseif ($Action -eq "unpack") {
    $dir = [System.IO.Path]::ChangeExtension($Target, $null)
    if ($dir -eq $Target) { $dir = $Target + "_out" }
    & $exe unpack $Target $dir
} elseif ($Action -eq "unpack_here") {
    $dir = Split-Path -Parent $Target
    if ([string]::IsNullOrEmpty($dir)) { $dir = "." }
    & $exe unpack $Target $dir
} else {
    Write-Host "Nieznana akcja: $Action" -ForegroundColor Red
    $LASTEXITCODE = 1
}

Write-Host ""
if ($LASTEXITCODE -eq 0) {
    Read-Host "Gotowe! Naci${s_ac}nij Enter, aby zamkn${a_og}${c_ac} okno"
} else {
    Write-Host "Operacja zako${n_ac}czy${l_st}a si${e_og} b${l_st}${e_og}dem (kod $LASTEXITCODE)." -ForegroundColor Red
    if ($Action -eq "unpack" -or $Action -eq "unpack_here") {
        Write-Host "Je${s_ac}li archiwum jest chronione has${l_st}em, otw${o_ac}rz je dwuklikiem w aplikacji BLITZ GUI." -ForegroundColor Yellow
    }
    Read-Host "Naci${s_ac}nij Enter, aby zamkn${a_og}${c_ac} okno"
}
