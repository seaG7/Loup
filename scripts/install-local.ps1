$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$InstallDir = if ($env:LOUP_INSTALL_DIR) { $env:LOUP_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "loup\bin" }
$TagsFile = Join-Path $PSScriptRoot "build-tags.txt"
$BuildTags = (Get-Content -Path $TagsFile -Raw).Trim()

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
$OutExe = Join-Path $InstallDir "loup.exe"

Push-Location $RepoRoot
try {
    $env:CGO_ENABLED = "0"
    go build -tags $BuildTags -trimpath -ldflags="-s -w -buildid=" -o $OutExe ./cmd/loup
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}

$SizeMB = [math]::Round((Get-Item $OutExe).Length / 1MB, 2)
$Ver = & $OutExe version
Write-Host "Installed $Ver -> $OutExe ($SizeMB MB)"
