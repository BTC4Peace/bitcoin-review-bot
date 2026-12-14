import { i18n } from './i18n'
import { sdk } from './sdk'

export const setInterfaces = sdk.setupInterfaces(async ({ effects }) => {
  const multi = sdk.MultiHost.of(effects, 'ui')
  const origin = await multi.bindPort(8790, {
    protocol: 'http',
    preferredExternalPort: 8790,
  })
  const ui = sdk.createInterface(effects, {
    name: i18n('Fuzz Lab Dashboard'),
    id: 'ui',
    description: i18n(
      'Read-only local web dashboard for fuzzing progress, Ephyra coverage, and private crashes.',
    ),
    type: 'ui',
    masked: false,
    schemeOverride: null,
    username: null,
    path: '',
    query: {},
  })
  return [await origin.export([ui])]
})
