import { sdk } from '../sdk'
import { dependencies } from '../dependencies'
import { setInterfaces } from '../interfaces'
import { versionGraph } from '../versions'
import { actions } from '../actions'
import { restoreInit } from '../backups'
import { initCredentials } from './initCredentials'
import { watchConfig } from './watchConfig'

export const init = sdk.setupInit(
  restoreInit,
  versionGraph,
  setInterfaces,
  actions,
  dependencies,
  initCredentials,
  watchConfig,
)

export const uninit = sdk.setupUninit(versionGraph)
