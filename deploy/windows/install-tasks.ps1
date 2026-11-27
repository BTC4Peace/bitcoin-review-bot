[CmdletBinding()]
param(
    [string]$PythonExe = "python",
    [string]$ConfigPath = "C:\bitcoin-review-bot\config.toml",
    [string]$WorkingDir = "C:\bitcoin-review-bot",
    [int]$PollIntervalMinutes = 15,
    [switch]$InstallWatch
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    throw "Config file not found at '$ConfigPath'. Copy config.example.toml to config.toml first."
}

$resolvedConfig = (Resolve-Path -LiteralPath $ConfigPath).Path
$resolvedWorkDir = (Resolve-Path -LiteralPath $WorkingDir).Path

$pollAction = New-ScheduledTaskAction `
    -Execute $PythonExe `
    -Argument "-m bitcoin_review_bot --config `"$resolvedConfig`" poll-once" `
    -WorkingDirectory $resolvedWorkDir

$pollTrigger = New-ScheduledTaskTrigger `
    -Once `
    -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $PollIntervalMinutes)

$pollSettings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

Register-ScheduledTask `
    -TaskName "BitcoinReviewBot-PollOnce" `
    -Action $pollAction `
    -Trigger $pollTrigger `
    -Settings $pollSettings `
    -Description "Periodic GitHub queue poll-once fallback for bitcoin-review-bot." `
    -Force | Out-Null

Write-Host "Registered scheduled task: BitcoinReviewBot-PollOnce (every $PollIntervalMinutes min)."

if ($InstallWatch) {
    $watchAction = New-ScheduledTaskAction `
        -Execute $PythonExe `
        -Argument "-m bitcoin_review_bot --config `"$resolvedConfig`" watch" `
        -WorkingDirectory $resolvedWorkDir

    $watchTrigger = New-ScheduledTaskTrigger -AtLogOn

    $watchSettings = New-ScheduledTaskSettingsSet `
        -MultipleInstances IgnoreNew `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit (New-TimeSpan -Days 365)

    Register-ScheduledTask `
        -TaskName "BitcoinReviewBot-Watch" `
        -Action $watchAction `
        -Trigger $watchTrigger `
        -Settings $watchSettings `
        -Description "Outbound ntfy SSE watcher for bitcoin-review-bot." `
        -Force | Out-Null

    Write-Host "Registered scheduled task: BitcoinReviewBot-Watch (AtLogOn)."
}

Write-Host "Store secrets in Windows Credential Manager (recommended) as Generic Credentials:"
Write-Host "  cmdkey /generic:bitcoin-review-bot/GH_TOKEN /user:token /pass:<PAT>"
Write-Host "  cmdkey /generic:bitcoin-review-bot/DEEPSEEK_API_KEY /user:token /pass:<KEY>"
Write-Host "  cmdkey /generic:bitcoin-review-bot/NTFY_TOPIC /user:token /pass:<TOPIC>"
Write-Host "  (Optional) cmdkey /generic:bitcoin-review-bot/NTFY_TOKEN /user:token /pass:<TOKEN>"
Write-Host "Or set GH_TOKEN, DEEPSEEK_API_KEY, NTFY_TOPIC, and NTFY_TOKEN as environment variables (env vars override Credential Manager)."
