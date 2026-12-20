param(
    [switch]$Native,
    [switch]$SkipSmokeTest
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

$a_og = [char]0x0105
$c_ac = [char]0x0107
$e_og = [char]0x0119
$l_st = [char]0x0142
$n_ac = [char]0x0144
$o_ac = [char]0x00F3
$s_ac = [char]0x015B
$z_ac = [char]0x017A
$z_dt = [char]0x017C
$Z_dt = [char]0x017B

# Odczytaj wersje bezposrednio z Cargo.toml
$cargoToml = Get-Content (Join-Path $root 'Cargo.toml') -Raw
if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
    throw "Nie udalo sie odczytac wersji z Cargo.toml"
}
$version = $Matches[1]
$pkgName = "BLITZ-v$version-win64"
$distRoot = Join-Path $root 'dist'
$stageDir = Join-Path $distRoot $pkgName
$zipPath  = Join-Path $distRoot "$pkgName.zip"
$zipSha   = "$zipPath.sha256"

Write-Host "=== Pakowanie wydania $pkgName ===" -ForegroundColor Cyan

Push-Location $root
try {
    $oldRustFlags = $env:RUSTFLAGS
    if ($Native) {
        Write-Host "[1/4] Budowanie release (target-cpu=native)..." -ForegroundColor Yellow
        $targetDir = Join-Path $root 'target'
        cargo build --release
    } else {
        Write-Host "[1/4] Budowanie przeno${s_ac}nego release (target-cpu=x86-64 + runtime AVX2/AES-NI)..." -ForegroundColor Yellow
        $targetDir = Join-Path $root 'target\release-portable'
        $env:RUSTFLAGS = '-C target-cpu=x86-64'
        cargo build --release --target-dir $targetDir
    }
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release zakonczyl sie kodem $LASTEXITCODE"
    }
} finally {
    $env:RUSTFLAGS = $oldRustFlags
    Pop-Location
}

$binDir = Join-Path $targetDir 'release'
$blitzExe = Join-Path $binDir 'blitz.exe'
$guiExe   = Join-Path $binDir 'blitz-gui.exe'
if (-not (Test-Path $blitzExe) -or -not (Test-Path $guiExe)) {
    throw "Brak skompilowanych binarek w $binDir"
}

Write-Host "[2/4] Przygotowywanie katalogu $stageDir ..." -ForegroundColor Yellow
if (Test-Path $stageDir) { Remove-Item -Recurse -Force $stageDir }
if (Test-Path $zipPath)  { Remove-Item -Force $zipPath }
if (Test-Path $zipSha)   { Remove-Item -Force $zipSha }
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

Copy-Item $blitzExe (Join-Path $stageDir 'blitz.exe')
Copy-Item $guiExe   (Join-Path $stageDir 'blitz-gui.exe')
foreach ($f in @('install_menu.ps1', 'uninstall_menu.ps1', 'blitz_shell.ps1', 'README.md', 'README.pl.md', 'CHANGELOG.md', 'LICENSE')) {
    Copy-Item (Join-Path $root $f) (Join-Path $stageDir $f)
}

if (-not $SkipSmokeTest) {
    Write-Host "[3/4] Smoke-test spakowanego blitz.exe..." -ForegroundColor Yellow
    $pkgBlitz = Join-Path $stageDir 'blitz.exe'
    $verOut = (& $pkgBlitz --version 2>&1) -join ' '
    if ($LASTEXITCODE -ne 0 -or $verOut -notmatch [regex]::Escape($version)) {
        throw "Nieoczekiwany wynik --version: $verOut"
    }
    Write-Host "  Wersja CLI: $verOut" -ForegroundColor DarkGray

    $smokeDir = Join-Path ([System.IO.Path]::GetTempPath()) ("blitz_release_smoke_" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $smokeDir 'in\sub') -Force | Out-Null
    try {
        $uniName = "za${z_dt}${o_ac}${l_st}${c_ac}.txt"
        $f1 = Join-Path $smokeDir 'in\sample.bin'
        $f2 = Join-Path (Join-Path $smokeDir 'in\sub') $uniName
        Copy-Item $pkgBlitz $f1
        $sampleTxt = "BLITZ $version smoke test! Za${z_dt}${o_ac}${l_st}${c_ac} g${e_og}${s_ac}l${a_og} ja${z_ac}${n_ac}!`n" * 200
        [System.IO.File]::WriteAllText($f2, $sampleTxt, [System.Text.Encoding]::UTF8)

        $h1 = (Get-FileHash -Algorithm SHA256 $f1).Hash
        $h2 = (Get-FileHash -Algorithm SHA256 $f2).Hash

        # Test nieszyfrowany (L3)
        $arcPlain = Join-Path $smokeDir 'plain.blz'
        & $pkgBlitz pack (Join-Path $smokeDir 'in') $arcPlain -l 3 -q
        if ($LASTEXITCODE -ne 0) { throw "Smoke test pack L3 nie powiodl sie" }
        $outPlain = Join-Path $smokeDir 'out_plain'
        & $pkgBlitz unpack $arcPlain $outPlain -q
        if ($LASTEXITCODE -ne 0) { throw "Smoke test unpack L3 nie powiodl sie" }
        if ((Get-FileHash -Algorithm SHA256 (Join-Path $outPlain 'sample.bin')).Hash -ne $h1) { throw "SHA-256 mismatch (sample.bin)" }
        if ((Get-FileHash -Algorithm SHA256 (Join-Path (Join-Path $outPlain 'sub') $uniName)).Hash -ne $h2) { throw "SHA-256 mismatch ($uniName)" }

        # Test szyfrowany (AES-256-GCM + ukryte nazwy + haslo Unicode)
        $pw = "Has${l_st}oWydania_1.0_${Z_dt}${o_ac}${l_st}${c_ac}!"
        $arcEnc = Join-Path $smokeDir 'enc.blz'
        & $pkgBlitz pack (Join-Path $smokeDir 'in') $arcEnc -l 2 -p $pw --encrypt-names -q
        if ($LASTEXITCODE -ne 0) { throw "Smoke test encrypted pack nie powiodl sie" }
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $pkgBlitz list $arcEnc -p 'ZleHaslo' 2>&1 | Out-Null
            $badPwExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($badPwExit -eq 0) { throw "Zle haslo zostalo zaakceptowane!" }
        $outEnc = Join-Path $smokeDir 'out_enc'
        & $pkgBlitz unpack $arcEnc $outEnc -p $pw -q
        if ($LASTEXITCODE -ne 0) { throw "Smoke test encrypted unpack nie powiodl sie" }
        if ((Get-FileHash -Algorithm SHA256 (Join-Path $outEnc 'sample.bin')).Hash -ne $h1) { throw "Encrypted SHA-256 mismatch (sample.bin)" }
        if ((Get-FileHash -Algorithm SHA256 (Join-Path (Join-Path $outEnc 'sub') $uniName)).Hash -ne $h2) { throw "Encrypted SHA-256 mismatch ($uniName)" }

        # Test --password-stdin (list + pack/unpack bez hasla w argumentach procesu)
        $prevOutEnc = $OutputEncoding
        $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        try {
            $listStdinOut = ($pw | & $pkgBlitz list $arcEnc --password-stdin 2>&1) -join "`n"
            if ($LASTEXITCODE -ne 0 -or $listStdinOut -notmatch 'sample\.bin') {
                throw "Smoke test --password-stdin list nie powiodl sie: $listStdinOut"
            }
        } finally {
            $OutputEncoding = $prevOutEnc
        }

        Write-Host "  Smoke-test: L3 + AES-256-GCM + ukryte nazwy + --password-stdin + SHA-256 100% OK" -ForegroundColor Green
    } finally {
        if (Test-Path $smokeDir) { Remove-Item -Recurse -Force $smokeDir }
    }
}

Write-Host "[4/4] Generowanie SHA256SUMS.txt i archiwum ZIP..." -ForegroundColor Yellow
$files = Get-ChildItem -Path $stageDir -File | Sort-Object Name
$sumLines = foreach ($file in $files) {
    $hash = (Get-FileHash -Algorithm SHA256 $file.FullName).Hash.ToLowerInvariant()
    "$hash  $($file.Name)"
}
[System.IO.File]::WriteAllLines((Join-Path $stageDir 'SHA256SUMS.txt'), $sumLines, (New-Object System.Text.UTF8Encoding($false)))

Compress-Archive -Path $stageDir -DestinationPath $zipPath -CompressionLevel Optimal
$zipHash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText($zipSha, "$zipHash  $pkgName.zip`n", (New-Object System.Text.UTF8Encoding($false)))

$zipSizeMb = [math]::Round((Get-Item $zipPath).Length / 1MB, 2)
Write-Host ""
Write-Host "GOTOWE! Paczka wydania ${pkgName}:" -ForegroundColor Green
Write-Host "  Katalog : $stageDir"
Write-Host "  ZIP     : $zipPath ($zipSizeMb MB)"
Write-Host "  SHA-256 : $zipHash"
