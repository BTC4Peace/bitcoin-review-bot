import { VersionGraph } from '@start9labs/start-sdk'
import { current } from './current'
import { v0_1_0_3 } from './v0_1_0_3'
import { v0_2_0_0 } from './v0_2_0_0'
import { v0_2_0_1 } from './v0_2_0_1'
import { v0_2_0_2 } from './v0_2_0_2'
import { v0_2_0_3 } from './v0_2_0_3'
import { v0_2_0_4 } from './v0_2_0_4'
import { v0_2_0_5 } from './v0_2_0_5'
import { v0_2_0_6 } from './v0_2_0_6'
import { v0_3_0_0 } from './v0_3_0_0'
import { v0_4_0_0 } from './v0_4_0_0'
import { v0_4_0_1 } from './v0_4_0_1'
import { v0_4_0_2 } from './v0_4_0_2'
import { v0_4_0_3 } from './v0_4_0_3'
import { v0_4_0_4 } from './v0_4_0_4'
import { v0_4_0_5 } from './v0_4_0_5'
import { v0_4_0_6 } from './v0_4_0_6'
import { v0_4_0_7 } from './v0_4_0_7'

export const versionGraph = VersionGraph.of({
  current,
  other: [
    v0_4_0_7,
    v0_4_0_6,
    v0_4_0_5,
    v0_4_0_4,
    v0_4_0_3,
    v0_4_0_2,
    v0_4_0_1,
    v0_4_0_0,
    v0_3_0_0,
    v0_2_0_6,
    v0_2_0_5,
    v0_2_0_4,
    v0_2_0_3,
    v0_2_0_2,
    v0_2_0_1,
    v0_2_0_0,
    v0_1_0_3,
  ],
})
