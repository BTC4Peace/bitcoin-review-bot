import { sdk } from '../sdk'
import { storeJson } from '../fileModels/store.json'
import { hasRequiredRepoConfig } from '../configBuilder'
import { i18n } from '../i18n'

const { InputSpec, Value } = sdk

const inputSpec = InputSpec.of({
  prNumber: Value.number({
    name: i18n('Pull Request Number'),
    description: i18n(
      'Open pull request number on your configured target repository to re-review on the next sync cycle.',
    ),
    required: true,
    default: null,
    integer: true,
    min: 1,
    max: 10000000,
    step: 1,
    units: null,
    placeholder: '42',
  }),
  allowDynamic: Value.toggle({
    name: i18n('Run Dynamic Verification'),
    description: i18n(
      'Run full Phase 2/3 dynamic verification and fuzzing on this PR. Only enable for PRs you trust.',
    ),
    default: true,
  }),
  collapsePrior: Value.toggle({
    name: i18n('Collapse Previous Review Comment'),
    description: i18n(
      'Collapse the bot previous review comments on this PR once the new review is posted.',
    ),
    default: true,
  }),
})

export const reReviewPr = sdk.Action.withInput(
  're-review-pr',

  async () => ({
    name: i18n('Re-Review Target PR'),
    description: i18n(
      'Queue a specific open pull request on your target repository for immediate Priority-0 re-review on the next sync cycle (leaves PR labels unchanged).',
    ),
    warning: null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),

  inputSpec,

  async () => null,

  async ({ effects, input }) => {
    const store = await storeJson.read().once()
    if (!store || !hasRequiredRepoConfig(store)) {
      throw new Error(
        i18n('Configure Pipeline & Sync before queueing a PR re-review.'),
      )
    }

    const prNum = Math.trunc(input.prNumber)
    if (!Number.isFinite(prNum) || prNum < 1) {
      throw new Error(i18n('Pull request number must be a positive integer.'))
    }

    const mounts = sdk.Mounts.of().mountVolume({
      volumeId: 'main',
      subpath: null,
      mountpoint: '/data',
      readonly: false,
    })

    const targetRepo = store.targetRepo.trim()
    await sdk.SubContainer.withTemp(
      effects,
      { imageId: 'bitcoin-review-bot' },
      mounts,
      're-review-pr',
      async (sub) => {
        await sub.execFail(
          [
            '/bin/bash',
            '-c',
            [
              'set -euo pipefail',
              'if [ "$(id -u)" = "0" ]; then',
              '  if [ -d /data ] && [ ! -L /data ] && [ "$(stat -c %u /data)" = "0" ]; then chown bot:bot /data; fi',
              '  if [ -e /data/work ] && [ ! -L /data/work ] && [ "$(stat -c %u /data/work)" = "0" ]; then chown -R bot:bot /data/work; fi',
              '  exec gosu bot python3 -c "$PY_CODE"',
              'fi',
              'exec python3 -c "$PY_CODE"',
            ].join('\n'),
          ],
          {
            env: {
              PR_NUMBER: String(prNum),
              ALLOW_DYNAMIC: input.allowDynamic ? '1' : '0',
              COLLAPSE_PRIOR: input.collapsePrior ? '1' : '0',
              PY_CODE: [
                'import os',
                'from pathlib import Path',
                'from bitcoin_review_bot.direct_sync import enqueue_manual_rereview',
                'enqueue_manual_rereview(',
                '    Path("/data/work"),',
                '    int(os.environ["PR_NUMBER"]),',
                '    allow_dynamic=os.environ.get("ALLOW_DYNAMIC") == "1",',
                '    collapse_prior=os.environ.get("COLLAPSE_PRIOR") == "1",',
                ')',
              ].join('\n'),
            },
          },
        )
      },
    )

    return {
      version: '1',
      title: i18n('PR Re-Review Queued'),
      message: i18n(
        'Queued PR for Priority-0 re-review on the next sync cycle (PR labels will not be modified).',
      ),
      result: {
        type: 'single',
        value: `${targetRepo}#${prNum} (dynamic=${input.allowDynamic ? 'on' : 'off'}, collapse_previous=${input.collapsePrior ? 'on' : 'off'}, labels=unchanged)`,
        copyable: true,
        qr: false,
        masked: false,
        launchable: false,
      },
    }
  },
)
