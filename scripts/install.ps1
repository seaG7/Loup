$ErrorActionPreference = "Stop"

$Repo = "seaG7/Loup"
$LocalAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath("LocalApplicationData") }
$DefaultInstallDir = if ($LocalAppData) { Join-Path $LocalAppData "loup\bin" } else { Join-Path $HOME ".local\bin" }
$InstallDir = if ($env:LOUP_INSTALL_DIR) { $env:LOUP_INSTALL_DIR } else { $DefaultInstallDir }
$Version = if ($env:LOUP_VERSION) { $env:LOUP_VERSION } else { "latest" }

$Arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
    "X64"   { "amd64" }
    "Arm64" { "arm64" }
    default { throw "Unsupported Windows architecture: $_" }
}

if ($Version -eq "latest") {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "loup-installer" }
    $Version = $release.tag_name
    if (-not $Version) {
        throw "Could not resolve latest release tag. Set `$env:LOUP_VERSION='vX.Y.Z' or install from source."
    }
}

$Archive = "loup_${Version}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("loup-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $ChecksumsPath = Join-Path $TmpDir "checksums.txt"

    Write-Host "Downloading $Archive..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing

    $ExpectedLine = Get-Content $ChecksumsPath | Where-Object { $_ -match "\s+$([regex]::Escape($Archive))$" } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Checksum entry for $Archive not found in checksums.txt"
    }
    $ExpectedHash = ($ExpectedLine -split '\s+')[0].ToLowerInvariant()
    $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 mismatch for $Archive (expected $ExpectedHash, got $ActualHash)"
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path (Join-Path $TmpDir "loup.exe") -Destination (Join-Path $InstallDir "loup.exe") -Force

    Write-Host "Installed loup ($Version) to $(Join-Path $InstallDir 'loup.exe')"
    if (-not ($env:PATH -split ';' | Where-Object { $_ -eq $InstallDir })) {
        Write-Host "Add to User PATH (PowerShell): `$u = [Environment]::GetEnvironmentVariable('Path','User'); [Environment]::SetEnvironmentVariable('Path', ((@(`$u, '$InstallDir') | Where-Object { `$_ }) -join ';'), 'User')"
    }
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
