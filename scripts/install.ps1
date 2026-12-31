$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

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
    # Resolve latest release tag via HTTPS redirect Location header (avoids GitHub API rate limits)
    $loc = ""
    try {
        $req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
        $req.Method = "HEAD"
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "loup-installer"
        $resp = $req.GetResponse()
        try {
            $loc = $resp.Headers["Location"]
        } finally {
            $resp.Close()
        }
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $loc = $_.Exception.Response.Headers["Location"]
            $_.Exception.Response.Close()
        }
    }
    if ($loc -and $loc -match '/releases/tag/([^/?#]+)') {
        $Version = $Matches[1]
    } else {
        $Version = ""
    }
    if (-not $Version) {
        throw "Could not resolve latest release tag. Set `$env:LOUP_VERSION='vX.Y.Z' or build via scripts/install-local.ps1."
    }
}

if ($Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$') {
    throw "Invalid LOUP_VERSION '$Version' (expected vX.Y.Z)"
}

$Archive = "loup_${Version}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("loup-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
$StageExe = ""

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $ChecksumsPath = Join-Path $TmpDir "checksums.txt"

    Write-Host "Downloading $Archive..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing

    $ExpectedHash = ""
    foreach ($line in (Get-Content $ChecksumsPath)) {
        $trimmed = $line.Trim()
        if (-not $trimmed) { continue }
        $parts = $trimmed -split '\s+', 2
        if ($parts.Count -eq 2) {
            $fname = $parts[1].TrimStart('*')
            if ($fname -eq $Archive) {
                $ExpectedHash = $parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if ($ExpectedHash -notmatch '^[0-9a-f]{64}$') {
        throw "Valid SHA-256 checksum entry for $Archive not found in checksums.txt"
    }
    $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 mismatch for $Archive (expected $ExpectedHash, got $ActualHash)"
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    $ExtractedExe = Join-Path $TmpDir "loup.exe"
    if (-not (Test-Path $ExtractedExe)) {
        throw "Archive $Archive did not contain loup.exe"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $TargetExe = Join-Path $InstallDir "loup.exe"
    $OldExe = Join-Path $InstallDir "loup.exe.old"
    $StageExe = Join-Path $InstallDir ("loup.exe.new." + [System.Guid]::NewGuid().ToString("N"))

    # Stage inside InstallDir FIRST, then perform same-volume rename swap with rollback on failure
    Copy-Item -Path $ExtractedExe -Destination $StageExe -Force
    if (Test-Path $OldExe) {
        Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue
    }
    $MovedOld = $false
    try {
        if (Test-Path $TargetExe) {
            Move-Item -Path $TargetExe -Destination $OldExe -Force
            $MovedOld = $true
        }
        Move-Item -Path $StageExe -Destination $TargetExe -Force
        $StageExe = ""
    } catch {
        if ($MovedOld -and (Test-Path $OldExe) -and -not (Test-Path $TargetExe)) {
            Move-Item -Path $OldExe -Destination $TargetExe -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    if (Test-Path $OldExe) {
        Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue
    }

    Write-Host "Installed loup ($Version) to $TargetExe"
    Write-Host "Existing Loup repos: run 'loup init --upgrade' to remove deprecated artifacts and refresh hooks/skills/configs."
    if (-not ($env:PATH -split ';' | Where-Object { $_ -eq $InstallDir })) {
        Write-Host "Add to User PATH (PowerShell): `$u = [Environment]::GetEnvironmentVariable('Path','User'); [Environment]::SetEnvironmentVariable('Path', ((@(`$u, '$InstallDir') | Where-Object { `$_ }) -join ';'), 'User')"
    }
} finally {
    if ($StageExe -and (Test-Path $StageExe)) {
        Remove-Item -Path $StageExe -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
