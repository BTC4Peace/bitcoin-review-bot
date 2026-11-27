[CmdletBinding()]
param(
    [string[]]$TaskNames = @("BitcoinReviewBot-PollOnce", "BitcoinReviewBot-Watch")
)

$ErrorActionPreference = "Stop"

foreach ($name in $TaskNames) {
    $existing = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        Write-Host "Unregistered scheduled task: $name"
    } else {
        Write-Host "Scheduled task not found (skipping): $name"
    }
}
