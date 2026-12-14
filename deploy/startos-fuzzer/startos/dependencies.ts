import { i18n } from './i18n'
import { sdk } from './sdk'

export const dependencies = sdk.Dependencies.of().addDependency(
  sdk.Dependency.optional('bitcoin-audit-worker', {
    description: i18n(
      'Optional static/dynamic PR verification worker; fuzzing auto-pauses when busy or warming.',
    ),
    metadata: {
      title: 'Bitcoin Audit Worker',
      icon: 'https://raw.githubusercontent.com/BTC4Peace/bitcoin-review-bot/main/deploy/startos-worker/icon.svg',
    },
    versionRange: '>=0.1.0:0',
    kind: 'exists',
    enabled: async ({ effects }) =>
      Boolean(
        await sdk
          .getServiceManifest(effects, 'bitcoin-audit-worker', (m) =>
            Boolean(m?.volumes.includes('public')),
          )
          .const(),
      ),
  }),
)
