import { sdk } from '../sdk'
import { configureWorker } from './configureWorker'
import { checkHealth } from './checkHealth'
import { rebuildIndex } from './rebuildIndex'
import { warmUpBuild } from './warmUpBuild'
import { clearBuildCache } from './clearBuildCache'
import { rotateApiKey } from './rotateApiKey'

export const actions = sdk.Actions.of()
  .addAction(configureWorker)
  .addAction(checkHealth)
  .addAction(rebuildIndex)
  .addAction(warmUpBuild)
  .addAction(clearBuildCache)
  .addAction(rotateApiKey)
