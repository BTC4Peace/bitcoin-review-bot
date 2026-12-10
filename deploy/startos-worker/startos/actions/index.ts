import { sdk } from '../sdk'
import { configureWorker } from './configureWorker'
import { checkHealth } from './checkHealth'
import { rebuildIndex } from './rebuildIndex'
import { warmUpBuild } from './warmUpBuild'
import { runDynamicDryRun } from './runDynamicDryRun'
import { clearBuildCache } from './clearBuildCache'
import { fuzzStatusAndCrashes } from './fuzzStatusAndCrashes'
import { rotateApiKey } from './rotateApiKey'

export const actions = sdk.Actions.of()
  .addAction(configureWorker)
  .addAction(checkHealth)
  .addAction(rebuildIndex)
  .addAction(warmUpBuild)
  .addAction(runDynamicDryRun)
  .addAction(clearBuildCache)
  .addAction(fuzzStatusAndCrashes)
  .addAction(rotateApiKey)
