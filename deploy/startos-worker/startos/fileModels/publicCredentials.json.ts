import { FileHelper, T, z } from '@start9labs/start-sdk'
import { sdk } from '../sdk'

export const publicCredentialsSchema = z.looseObject({
  apiKey: z.string().catch(''),
})

export type PublicCredentials = z.infer<typeof publicCredentialsSchema>

export const publicCredentialsJson = FileHelper.json(
  { base: sdk.volumes.public, subpath: 'credentials.json' },
  publicCredentialsSchema,
)

export async function writePublicCredentials(
  effects: T.Effects,
  apiKey: string,
): Promise<void> {
  const payload = JSON.stringify({ apiKey }, null, 2) + '\n'
  const mounts = sdk.Mounts.of().mountVolume({
    volumeId: 'public',
    subpath: null,
    mountpoint: '/run/worker-public',
    readonly: false,
  })

  await sdk.SubContainer.withTemp(
    effects,
    { imageId: 'bitcoin-audit-worker' },
    mounts,
    'write-public-credentials',
    async (sub) => {
      await sub.execFail(
        [
          '/bin/sh',
          '-c',
          'tmp="/run/worker-public/.credentials.json.tmp.$$" && umask 022 && printf "%s" "$CRED_PAYLOAD" > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" /run/worker-public/credentials.json',
        ],
        { env: { CRED_PAYLOAD: payload } },
      )
    },
  )
}
