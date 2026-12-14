import { sdk } from '../sdk'
import { configureFuzzer } from './configureFuzzer'
import { configureLlmAuthor } from './configureLlmAuthor'
import { fuzzStatusAndCrashes } from './fuzzStatusAndCrashes'
import { fuzzSpecificRef } from './fuzzSpecificRef'
import { runEphyraCampaign } from './runEphyraCampaign'
import { checkCredits } from './checkCredits'
import { clearCache } from './clearCache'

export const actions = sdk.Actions.of()
  .addAction(configureFuzzer)
  .addAction(configureLlmAuthor)
  .addAction(fuzzStatusAndCrashes)
  .addAction(fuzzSpecificRef)
  .addAction(runEphyraCampaign)
  .addAction(checkCredits)
  .addAction(clearCache)
