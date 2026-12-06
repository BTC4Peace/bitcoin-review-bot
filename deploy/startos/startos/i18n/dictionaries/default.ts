export const DEFAULT_LANG = 'en_US'

const dict = {
  'Starting Bitcoin Review Bot': 0,
  'Review Bot Daemon': 1,
  'Bitcoin Review Bot is running': 2,
  'Waiting for Bitcoin Review Bot configuration': 3,
  'Configure credentials before starting Bitcoin Review Bot': 4,
  'Configure target and fork repositories before starting Bitcoin Review Bot': 5,

  // configureCredentials
  'Configure Credentials': 6,
  'Set GitHub PAT, DeepSeek API key, GitHub App Client ID, and GitHub App private key (.pem). Leave secret fields blank to keep existing values.': 7,
  'GitHub Token (GH_TOKEN)': 8,
  'Personal Access Token for pushing mirror branches to your fork repo. Leave blank to keep saved token.': 9,
  'DeepSeek API Key': 10,
  'API key for deepseek-v4-pro. Leave blank to keep saved key.': 11,
  'GitHub App Client ID': 12,
  'GitHub App client ID used to open and comment on PRs.': 13,
  'GitHub App Private Key (.pem)': 14,
  'Full PEM contents (raw or base64-encoded). Leave blank to keep saved key.': 15,
  'Gemini API Key (optional)': 16,
  'Optional GEMINI_API_KEY for non-interactive agy auth. Leave blank to use Google account OAuth or keep saved key.': 17,
  'Credentials Saved': 18,
  'Credentials updated in encrypted StartOS storage. Restart the service if already running.': 19,
  'Missing required credentials: GH_TOKEN, DeepSeek API Key, GitHub App Client ID, and GitHub App private key (.pem) must all be set.': 20,

  // configureBot
  'Configure Pipeline & Sync': 21,
  'Set target and fork repositories, trusted authors, AI backend roles, model names, timeouts, and rate limits.': 22,
  'Target Repository': 23,
  'GitHub repository where audited PRs and reviews are posted (owner/repo).': 24,
  'Target Base Branch': 25,
  'Fork Repository': 26,
  'Your fork repository where mirror branches are pushed (owner/repo).': 27,
  'Upstream Git URL': 28,
  'Upstream Branch': 29,
  'Branch Prefix': 30,
  'Reviewed Label (blank to disable)': 31,
  'Review Open Target PRs': 32,
  'Trusted Authors (comma-separated)': 33,
  'Optional GitHub usernames whose open PRs are always audited.': 34,
  'Trusted Author Associations (comma-separated)': 35,
  'Audit A Backend': 36,
  'Audit B Backend': 37,
  'Judge Backend': 38,
  'DeepSeek API': 39,
  'Antigravity CLI (agy)': 40,
  'DeepSeek Model': 41,
  'Antigravity (agy) Model': 42,
  'Audit Soft Timeout (seconds)': 43,
  'Audit Hard Timeout (seconds)': 44,
  'Judge Soft Timeout (seconds)': 45,
  'Judge Hard Timeout (seconds)': 46,
  'Max New PRs Per Run': 47,
  'Max Reviews Per Day': 48,
  'Max Reviews Per PR': 49,
  'Cleanup Stale Fork Branches': 50,
  'Fork Branch Retention Days': 51,
  'Poll Interval (seconds)': 52,
  'Target Repository and Fork Repository must be in owner/repo format.': 53,
  'Configuration Updated': 54,
  'Pipeline and direct-sync configuration saved.': 55,

  // importSyncState
  'Import Sync State': 56,
  'Paste direct_sync_state.json from another machine (e.g. Windows) to migrate cleanly with zero duplicate PRs.': 57,
  'This overwrites /data/work/direct_sync_state.json inside the service volume.': 58,
  'Sync State JSON': 59,
  'Paste the full contents of direct_sync_state.json.': 60,
  'Sync State Imported': 61,
  'Saved /data/work/direct_sync_state.json successfully.': 62,
  'Invalid JSON: expected a JSON object matching direct_sync_state.json.': 63,

  // runDryRun
  'Run Dry-Run Check': 64,
  'Execute sync-upstream --dry-run to verify git sync, GitHub auth, and pending queue without spending AI tokens or opening PRs.': 65,
  'Dry-Run Output': 66,
  'Completed sync-upstream --dry-run.': 67,
  'Configure Credentials before running a dry-run check.': 68,
  'Configure Pipeline & Sync before running a dry-run check.': 69,
  'Fallback on Single-Model Failure': 70,
  'When OFF, abort and retry on the next poll cycle if either auditor or the judge fails instead of posting a degraded single-model review.': 71,

  // exportSyncState
  'Export Sync State': 72,
  'View, copy, or download /data/work/direct_sync_state.json for backup or migrating to another machine.': 73,
  'No sync state file found at /data/work/direct_sync_state.json yet.': 74,
  'Sync State Export': 75,
  'Contents of /data/work/direct_sync_state.json.': 76,

  // credit/quota floors & checkCredits
  'DeepSeek Minimum Balance (USD)': 77,
  'Pause audits when DeepSeek balance falls below this USD floor (0 = check availability only).': 78,
  'Antigravity Min 5h Quota Remaining (%)': 79,
  'Pause audits when the 5-hour quota drops below this percentage (0 = check exhaustion only).': 80,
  'Antigravity Min Weekly Quota Remaining (%)': 81,
  'Pause audits when the weekly quota drops below this percentage (0 = check exhaustion only).': 82,
  'Allow Antigravity Paid AI Credits (useG1Credits)': 83,
  'Keep OFF to prevent the bot from spending paid personal AI credits if subscription quota runs out.': 84,
  'Check AI Credits & Quotas': 85,
  'Query live DeepSeek balance and Antigravity (agy) 5-hour / weekly quotas for all configured LLMs without spending any tokens.': 86,
  'Configure Credentials before checking AI credits and quotas.': 87,
  'Configure Pipeline & Sync before checking AI credits and quotas.': 88,
  'AI Credits & Quotas': 89,
  'All required LLM backends passed credit and quota checks.': 90,
  'One or more LLM backends are below floor or unavailable (audits paused).': 91,
} as const

/**
 * Plumbing. DO NOT EDIT.
 */
export type I18nKey = keyof typeof dict
export type LangDict = Record<(typeof dict)[I18nKey], string>
export default dict
