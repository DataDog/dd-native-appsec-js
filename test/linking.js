/**
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 * This product includes software developed at Datadog (https://www.datadoghq.com/). Copyright 2021 Datadog, Inc.
 **/
'use strict'

const { it, describe } = require('mocha')
const assert = require('assert')
const fs = require('fs')

describe('linking', () => {
  // Every libddwaf.so has the soname libddwaf.so, so the dynamic loader reuses the first one
  // loaded. With another tracer copy in the process, we would get its libddwaf version.
  const linuxIt = process.platform === 'linux' ? it : it.skip
  linuxIt('should not load a shared libddwaf', () => {
    require('..')
    const maps = fs.readFileSync('/proc/self/maps', 'utf8')
    assert.doesNotMatch(maps, /libddwaf\.so/)
  })
})
