import { setupManifest } from '@start9labs/start-sdk'
import { long, short } from './i18n'

export const manifest = setupManifest({
  id: 'bitcoin-review-bot',
  title: 'Bitcoin Review Bot',
  license: 'MIT',
  packageRepo: 'https://github.com/BTC4Peace/bitcoin-review-bot',
  upstreamRepo: 'https://github.com/BTC4Peace/bitcoin-review-bot',
  marketingUrl: 'https://github.com/BTC4Peace/bitcoin-review-bot',
  donationUrl: null,
  description: { short, long },
  volumes: ['main', 'startos'],
  images: {
    'bitcoin-review-bot': {
      source: { dockerBuild: {} },
      arch: ['x86_64'],
      emulateMissing: false,
    },
  },
})
