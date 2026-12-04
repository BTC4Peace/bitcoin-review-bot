import { sdk } from '../sdk'
import { configureCredentials } from './configureCredentials'
import { configureBot } from './configureBot'
import { importSyncState } from './importSyncState'
import { runDryRun } from './runDryRun'

export const actions = sdk.Actions.of()
  .addAction(configureCredentials)
  .addAction(configureBot)
  .addAction(importSyncState)
  .addAction(runDryRun)
