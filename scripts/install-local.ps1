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

$GitVer = ""
$StageExe = "$OutExe.new"
$OldExe = "$OutExe.old"
$PrevCGO = $env:CGO_ENABLED

Push-Location $RepoRoot
try {
    # PowerShell 5.1 turns native stderr into terminating RemoteException under $ErrorActionPreference="Stop"
    $prevEAP = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $desc = (& git describe --tags --always --dirty 2>$null)
        if ($LASTEXITCODE -eq 0 -and $desc) {
            $GitVer = ($desc | Select-Object -First 1).Trim().TrimStart('v')
        }
    } catch {
        $GitVer = ""
    } finally {
        $ErrorActionPreference = $prevEAP
    }

    $LdFlags = "-s -w -buildid="
    if ($GitVer) {
        $LdFlags = "$LdFlags -X main.version=$GitVer"
    }

    if (Test-Path $StageExe) { Remove-Item -Path $StageExe -Force -ErrorAction SilentlyContinue }
    if (Test-Path $OldExe) { Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue }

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
        -ldflags="$LdFlags" -o $StageExe ./cmd/loup
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    $MovedOld = $false
    try {
        if (Test-Path $OutExe) {
            Move-Item -Path $OutExe -Destination $OldExe -Force
            $MovedOld = $true
        }
        Move-Item -Path $StageExe -Destination $OutExe -Force
    } catch {
        if ($MovedOld -and (Test-Path $OldExe) -and -not (Test-Path $OutExe)) {
            Move-Item -Path $OldExe -Destination $OutExe -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    if (Test-Path $OldExe) {
        Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue
    }
} finally {
    if (Test-Path $StageExe) { Remove-Item -Path $StageExe -Force -ErrorAction SilentlyContinue }
    if ($null -eq $PrevCGO) {
        Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue
    } else {
        $env:CGO_ENABLED = $PrevCGO
    }
    Pop-Location
}

$SizeBytes = (Get-Item $OutExe).Length
$SizeMB = [math]::Round($SizeBytes / 1MB, 2)
$MaxBytes = [int64]($MaxSizeMB * 1024 * 1024)
$Ver = & $OutExe version
Write-Host "Installed $Ver -> $OutExe ($SizeMB MB / $SizeBytes bytes, limit $MaxSizeMB MB)"
Write-Host "Existing Loup repos: run 'loup init --upgrade' to remove deprecated artifacts and refresh hooks/skills/configs."
if ($MaxBytes -gt 0 -and $SizeBytes -gt $MaxBytes) {
    Write-Error "Binary size $SizeBytes bytes ($SizeMB MB) exceeds limit $MaxBytes bytes ($MaxSizeMB MB)"
    exit 1
}
