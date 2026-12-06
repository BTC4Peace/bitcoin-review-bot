import { setupManifest } from '@start9labs/start-sdk'
import { long, short } from './i18n'

export const manifest = setupManifest({
  id: 'bitcoin-audit-worker',
  title: 'Bitcoin Audit Worker',
  license: 'MIT',
  packageRepo: 'https://github.com/BTC4Peace/bitcoin-review-bot',
  upstreamRepo: 'https://github.com/BTC4Peace/bitcoin-review-bot',
  marketingUrl: 'https://github.com/BTC4Peace/bitcoin-review-bot',
  donationUrl: null,
  description: { short, long },
  volumes: ['main', 'startos', 'public'],
  images: {
    'bitcoin-audit-worker': {
      source: { dockerBuild: {} },
      arch: ['x86_64'],
      emulateMissing: false,
    },
  },
})
