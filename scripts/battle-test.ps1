param(
    [string[]]$Repos = @(),
    [int]$Commits = 50,
    [string]$Binary = "",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$TagsFile = Join-Path $PSScriptRoot "build-tags.txt"
$BuildTags = (Get-Content -Path $TagsFile -Raw).Trim()

if (-not $OutDir) {
    $OutDir = Join-Path $env:TEMP "loup-battle-out"
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$PrevCGO = $env:CGO_ENABLED
# Build slim static binary once unless caller passed an existing binary
if (-not $Binary) {
    $Binary = Join-Path $OutDir "loup-slim.exe"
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
            -ldflags="-s -w -buildid=" -o $Binary ./cmd/loup
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
    } finally {
        if ($null -eq $PrevCGO) {
            Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue
        } else {
            $env:CGO_ENABLED = $PrevCGO
        }
        Pop-Location
    }
}

$BinSizeMB = [math]::Round((Get-Item $Binary).Length / 1MB, 2)
Write-Host "Using slim binary: $Binary ($BinSizeMB MB)"

if ($Repos.Count -eq 0) {
    $Repos = @($RepoRoot)
}

$SummaryLines = @()
Push-Location $RepoRoot
try {
    foreach ($Target in $Repos) {
        $Resolved = (Resolve-Path $Target).Path
        $Name = Split-Path -Leaf $Resolved
        $JsonOut = Join-Path $OutDir "$Name.json"
        $MdOut = Join-Path $OutDir "$Name.md"

        Write-Host ""
        Write-Host "=== Running battle harness on $Name ($Resolved, last $Commits commits) ==="
        $env:LOUP_BATTLE_REPO = $Resolved
        $env:LOUP_BATTLE_COMMITS = "$Commits"
        $env:LOUP_BATTLE_BIN = $Binary
        $env:LOUP_BATTLE_JSON_OUT = $JsonOut
        $env:LOUP_BATTLE_MD_OUT = $MdOut

        go test -tags "$BuildTags,eval_battle" -count=1 -timeout 15m -v -run TestBattleHarness ./eval
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Battle harness failed on $Name"
            exit $LASTEXITCODE
        }
        if (Test-Path $MdOut) {
            $SummaryLines += (Get-Content -Path $MdOut -Raw)
            $SummaryLines += ""
        }
    }
} finally {
    Remove-Item Env:\LOUP_BATTLE_REPO -ErrorAction SilentlyContinue
    Remove-Item Env:\LOUP_BATTLE_COMMITS -ErrorAction SilentlyContinue
    Remove-Item Env:\LOUP_BATTLE_BIN -ErrorAction SilentlyContinue
    Remove-Item Env:\LOUP_BATTLE_JSON_OUT -ErrorAction SilentlyContinue
    Remove-Item Env:\LOUP_BATTLE_MD_OUT -ErrorAction SilentlyContinue
    Pop-Location
}

$CombinedMd = Join-Path $OutDir "SUMMARY.md"
Set-Content -Path $CombinedMd -Value ($SummaryLines -join "`n") -Encoding UTF8
Write-Host ""
Write-Host "Battle summary written to $CombinedMd"
