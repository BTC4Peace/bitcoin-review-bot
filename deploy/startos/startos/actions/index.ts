import { sdk } from '../sdk'
import { configureCredentials } from './configureCredentials'
import { configureBot } from './configureBot'
import { importSyncState } from './importSyncState'
import { exportSyncState } from './exportSyncState'
import { checkCredits } from './checkCredits'
import { runDryRun } from './runDryRun'
import { reReviewPr } from './reReviewPr'

export const actions = sdk.Actions.of()
  .addAction(configureCredentials)
  .addAction(configureBot)
  .addAction(importSyncState)
  .addAction(exportSyncState)
  .addAction(checkCredits)
  .addAction(runDryRun)
  .addAction(reReviewPr)
