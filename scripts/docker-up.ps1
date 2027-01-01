$refreshAgy = $false
$ComposeArgs = [System.Collections.Generic.List[string]]::new()
foreach ($rawArg in $args) {
    $argStr = [string]$rawArg
    if ($argStr -ieq "-RefreshAgy" -or $argStr -ieq "--refresh-agy") {
        $refreshAgy = $true
    } else {
        $ComposeArgs.Add($argStr)
    }
}

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ComposeFile = Join-Path $RepoRoot "deploy\docker\docker-compose.yml"

$gitSha = ""
$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = "Continue"
    $gitCmd = Get-Command git -ErrorAction SilentlyContinue
    if ($null -ne $gitCmd) {
        $rawSha = & git -C $RepoRoot rev-parse --short=7 HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $rawSha) {
            $gitSha = ($rawSha | Select-Object -First 1).Trim()
            if ($gitSha) {
                $dirtyOut = & git -C $RepoRoot status --porcelain -- src companion pyproject.toml deploy/docker deploy/startos/entrypoint.sh deploy/startos-worker/entrypoint.sh deploy/startos-worker/THIRD_PARTY_NOTICES.md 2>$null
                if ($LASTEXITCODE -eq 0 -and $dirtyOut) {
                    $gitSha = "$gitSha-dirty"
                }
            }
        }
    }
} finally {
    $ErrorActionPreference = $prevEap
}

$buildTime = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$displaySha = if ($gitSha) { $gitSha } else { "<none>" }
if ($refreshAgy) {
    Write-Host "Building with GIT_SHA=$displaySha BUILD_TIME=$buildTime AGY_CACHE_BUST=$buildTime"
} else {
    Write-Host "Building with GIT_SHA=$displaySha BUILD_TIME=$buildTime"
}

$hadGitSha = Test-Path Env:GIT_SHA
$prevGitSha = if ($hadGitSha) { $env:GIT_SHA } else { $null }
$hadBuildTime = Test-Path Env:BUILD_TIME
$prevBuildTime = if ($hadBuildTime) { $env:BUILD_TIME } else { $null }
$hadAgyCacheBust = Test-Path Env:AGY_CACHE_BUST
$prevAgyCacheBust = if ($hadAgyCacheBust) { $env:AGY_CACHE_BUST } else { $null }

$exitCode = 0
$prevComposeEap = $ErrorActionPreference
try {
    $ErrorActionPreference = "Continue"
    $env:GIT_SHA = $gitSha
    $env:BUILD_TIME = $buildTime
    if ($refreshAgy) {
        $env:AGY_CACHE_BUST = $buildTime
    }
    if ($ComposeArgs.Count -gt 0) {
        $composeArgArray = $ComposeArgs.ToArray()
        & docker compose -f $ComposeFile up -d --build @composeArgArray
    } else {
        & docker compose -f $ComposeFile up -d --build
    }
    $exitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevComposeEap
    if ($hadGitSha) {
        $env:GIT_SHA = $prevGitSha
    } else {
        Remove-Item Env:GIT_SHA -ErrorAction SilentlyContinue
    }
    if ($hadBuildTime) {
        $env:BUILD_TIME = $prevBuildTime
    } else {
        Remove-Item Env:BUILD_TIME -ErrorAction SilentlyContinue
    }
    if ($hadAgyCacheBust) {
        $env:AGY_CACHE_BUST = $prevAgyCacheBust
    } else {
        Remove-Item Env:AGY_CACHE_BUST -ErrorAction SilentlyContinue
    }
}

exit $exitCode
