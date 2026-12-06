import { i18n } from './i18n'
import { sdk } from './sdk'

export const dependencies = sdk.Dependencies.of().addDependency(
  sdk.Dependency.required('bitcoin-audit-worker', {
    description: i18n('Static AST analysis and historical bug RAG worker'),
    metadata: {
      title: 'Bitcoin Audit Worker',
      icon: 'https://raw.githubusercontent.com/BTC4Peace/bitcoin-review-bot/main/deploy/startos-worker/icon.svg',
    },
    versionRange: '>=0.1.0:0',
    kind: 'running',
    healthChecks: ['worker-api'],
  }),
)
