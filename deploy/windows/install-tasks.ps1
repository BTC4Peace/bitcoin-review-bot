[CmdletBinding()]
param(
    [string]$PythonExe = "python",
    [string]$ConfigPath = "C:\bitcoin-review-bot\config.toml",
    [string]$WorkingDir = "C:\bitcoin-review-bot",
    [int]$PollIntervalMinutes = 5,
    [int]$ExecutionTimeLimitMinutes = 60,
    [ValidateSet("poll-once", "sync-upstream")]
    [string]$Subcommand = "poll-once"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    throw "Config file not found at '$ConfigPath'. Copy config.example.toml to config.toml first."
}

$resolvedConfig = (Resolve-Path -LiteralPath $ConfigPath).Path
$resolvedWorkDir = (Resolve-Path -LiteralPath $WorkingDir).Path

$pollAction = New-ScheduledTaskAction `
    -Execute $PythonExe `
    -Argument "-m bitcoin_review_bot --config `"$resolvedConfig`" $Subcommand" `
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
    -ExecutionTimeLimit (New-TimeSpan -Minutes $ExecutionTimeLimitMinutes)

Register-ScheduledTask `
    -TaskName "BitcoinReviewBot-PollOnce" `
    -Action $pollAction `
    -Trigger $pollTrigger `
    -Settings $pollSettings `
    -Description "Periodic GitHub queue poll-once task for bitcoin-review-bot." `
    -Force | Out-Null

Write-Host "Registered scheduled task: BitcoinReviewBot-PollOnce (every $PollIntervalMinutes min)."
Write-Host "Store secrets in Windows Credential Manager (recommended, prompts interactively without saving to shell history):"
Write-Host "  cmdkey /generic:bitcoin-review-bot/GH_TOKEN /user:token /pass"
Write-Host "  cmdkey /generic:bitcoin-review-bot/DEEPSEEK_API_KEY /user:token /pass"
Write-Host "Or set GH_TOKEN and DEEPSEEK_API_KEY as environment variables (env vars override Credential Manager)."
