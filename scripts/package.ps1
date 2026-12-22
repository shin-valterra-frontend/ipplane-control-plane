# Build the release and package it: ipplane-<version>-windows-x64.zip (+ SHA256SUMS).
# Usage: powershell -File scripts/package.ps1 [-Version 0.1.4] [-Out dist] [-WithGui] [-Installer]
param([string]$Version = "0.1.4", [string]$Out = "dist", [switch]$WithGui, [switch]$Installer)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

cargo build --release -p ipplane-control-plane --bins
if ($LASTEXITCODE -ne 0) { throw "release build failed" }

$name = "ipplane-$Version-windows-x64"
$dir = Join-Path $Out $name
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
New-Item -ItemType Directory -Force (Join-Path $dir "docs") | Out-Null
Copy-Item target/release/ipplane.exe, target/release/ipplane-diag.exe $dir
Copy-Item policy.toml, presets.toml $dir
Copy-Item assets/accounts.production.yaml (Join-Path $dir "docs/accounts.yaml")
Copy-Item docs/accounts.yaml (Join-Path $dir "docs/accounts.sample.yaml")
New-Item -ItemType Directory -Force (Join-Path $dir "presets") | Out-Null
Copy-Item presets/*.yaml (Join-Path $dir "presets")
Copy-Item assets/geo/dbip-country-lite.mmdb, assets/geo/ATTRIBUTION.txt $dir
Copy-Item docs/RUNBOOK.md, docs/wfp-safety.md, docs/USER_GUIDE.md, docs/proxy-pool.example.yaml (Join-Path $dir "docs")
Set-Content (Join-Path $dir "VERSION") $Version
$setup = $null
if ($WithGui -or $Installer) {
  Push-Location app
  npm ci
  if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
  if ($Installer) {
    # NSIS 1-click installer: installs ipplane.exe, ipplane-diag.exe, defaults and docs; the GUI
    # asks for Administrator on launch. Operator data lives in %ProgramData%\IppLane, not here.
    npm run tauri -- build --config src-tauri/tauri.installer.conf.json
  } else {
    npm run tauri -- build --no-bundle
  }
  if ($LASTEXITCODE -ne 0) { throw "GUI build failed" }
  Pop-Location
  Copy-Item app/src-tauri/target/release/ipplane-app.exe (Join-Path $dir "ipplane-gui.exe")
  if ($Installer) {
    $built = Get-ChildItem app/src-tauri/target/release/bundle/nsis -Filter "*-setup.exe" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $built) { throw "installer was not produced" }
    $setup = Join-Path (Join-Path (Get-Location).Path $Out) ("IppLane-" + $Version + "-windows-x64-setup.exe")  # absolute: .NET resolves relative paths against its own cwd, not PowerShell's
    Copy-Item $built.FullName $setup -Force
    $h = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
    [IO.File]::WriteAllText("$setup.sha256", "$h  " + (Split-Path $setup -Leaf) + "`n")
    Write-Host "installer: $setup"
  }
}

# Self-test the packaged binary on a clean config (IP-literal proxies, nothing touches the network).
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ipplane-selftest-" + [guid]::NewGuid())
New-Item -ItemType Directory -Force (Join-Path $tmp "docs") | Out-Null
Copy-Item (Join-Path $dir "policy.toml"), (Join-Path $dir "presets.toml") $tmp
@"
accounts:
  - {id: t_us_01, region: Us, locked_region: false, asn: 1, proxy_url: "socks5://203.0.113.1:1080"}
  - {id: acc_uk_01, region: Uk, locked_region: true, asn: 5089, proxy_url: "socks5://203.0.113.2:1080"}
"@ | Set-Content (Join-Path $tmp "docs/accounts.yaml")
& (Join-Path $dir "ipplane.exe") validate --root $tmp
if ($LASTEXITCODE -ne 0) { throw "packaged ipplane.exe failed its self-test (exit $LASTEXITCODE)" }
Remove-Item -Recurse -Force $tmp

$root = (Resolve-Path $dir).Path
$files = @(Get-ChildItem $root -Recurse -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" })
$lines = @($files | Get-FileHash -Algorithm SHA256 |
  ForEach-Object { "{0}  {1}" -f $_.Hash.ToLower(), $_.Path.Substring($root.Length + 1).Replace("\", "/") })
# LF endings so `sha256sum -c` accepts the file
[IO.File]::WriteAllText([IO.Path]::GetFullPath((Join-Path $root "SHA256SUMS.txt")), (($lines -join "`n") + "`n"))
$zip = Join-Path $Out "$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path $dir -DestinationPath $zip
Write-Host "packaged: $zip"
