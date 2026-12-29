param(
    [string]$OutPath = "",
    [double]$MaxSizeMB = 25.0
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$LocalAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath("LocalApplicationData") }
$DefaultInstallDir = if ($LocalAppData) { Join-Path $LocalAppData "loup\bin" } else { Join-Path $HOME ".local\bin" }
$InstallDir = if ($env:LOUP_INSTALL_DIR) { $env:LOUP_INSTALL_DIR } else { $DefaultInstallDir }
$OutExe = if ($OutPath) { $OutPath } else { Join-Path $InstallDir "loup.exe" }
$TagsFile = Join-Path $PSScriptRoot "build-tags.txt"
$BuildTags = (Get-Content -Path $TagsFile -Raw).Trim()

$OutDir = Split-Path -Parent $OutExe
if ($OutDir -and -not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

Push-Location $RepoRoot
try {
    $env:CGO_ENABLED = "0"
    go build -tags $BuildTags -trimpath `
        -gcflags="github.com/seaG7/Loup/cmd/...=-l" `
        -gcflags="net/...=-l" `
        -gcflags="crypto/...=-l" `
        -gcflags="vendor/...=-l" `
        -gcflags="encoding/...=-l" `
        -gcflags="go/...=-l" `
        -gcflags="github.com/yuin/...=-l" `
        -gcflags="github.com/odvcencio/gotreesitter/...=-l" `
        -ldflags="-s -w -buildid=" -o $OutExe ./cmd/loup
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}

$SizeBytes = (Get-Item $OutExe).Length
$SizeMB = [math]::Round($SizeBytes / 1MB, 2)
$MaxBytes = [int64]($MaxSizeMB * 1024 * 1024)
$Ver = & $OutExe version
Write-Host "Installed $Ver -> $OutExe ($SizeMB MB / $SizeBytes bytes, limit $MaxSizeMB MB)"
if ($MaxBytes -gt 0 -and $SizeBytes -gt $MaxBytes) {
    Write-Error "Binary size $SizeBytes bytes ($SizeMB MB) exceeds limit $MaxBytes bytes ($MaxSizeMB MB)"
    exit 1
}
