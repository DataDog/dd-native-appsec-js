'use strict'

const { describe, it } = require('mocha')
const assert = require('assert')

const path = require('path')
const { spawnSync } = require('child_process')
const { Worker } = require('worker_threads')

const { DDWAF } = require('..')
const rules = require('./rules.json')

const WORKER_PATH = path.join(__dirname, 'worker.js')

describe('worker threads', () => {
  it('should not crash when worker created after DDWAF', (done) => {
    const waf = new DDWAF(rules, 'recommended')
    const context = waf.createContext()

    const result1 = context.run({
      value_attack: 'whatev'
    }, 1e9)
    assert.strictEqual(result1?.status, 'match')

    const worker = new Worker(WORKER_PATH)

    worker.on('message', (result2) => {
      assert.strictEqual(result2?.status, 'match')

      const result3 = context.run({
        key_attack: { key: 'whatev' }
      }, 1e9)
      assert.strictEqual(result3?.status, 'match')

      context.dispose()
      waf.dispose()
      done()
    })
  })

  it('should not crash when worker created before DDWAF', (done) => {
    const worker = new Worker(WORKER_PATH)

    worker.on('message', (result1) => {
      assert.strictEqual(result1?.status, 'match')

      const waf = new DDWAF(rules, 'recommended')
      const context = waf.createContext()

      const result2 = context.run({
        value_attack: 'whatev'
      }, 1e9)
      assert.strictEqual(result2?.status, 'match')

      context.dispose()
      waf.dispose()
      done()
    })
  })

  // Terminating a worker makes N-API calls fail while native code still runs. That used to
  // abort the whole process from node-addon-api instead of only stopping the worker.
  it('should not abort the process when a worker is terminated during WAF calls', function () {
    this.timeout(20000)

    const workerCode = `
      const { DDWAF } = require(${JSON.stringify(path.join(__dirname, '..'))})
      const rules = require(${JSON.stringify(path.join(__dirname, 'rules.json'))})
      const data = {}
      for (let i = 0; i < 300; i++) data['k' + i] = [{ value: 'value_attack', number: i, flag: true }]
      require('worker_threads').parentPort.postMessage('ready')
      for (;;) {
        const waf = new DDWAF(rules, 'recommended', { obfuscatorKeyRegex: 'password' })
        waf.createOrUpdateConfig(rules, 'extra')
        const context = waf.createContext()
        context.run({ value_attack: data }, 1e9)
        const subcontext = context.createSubcontext()
        subcontext.run({ value_attack: 'whatev' }, 1e9)
        subcontext.dispose()
        waf.removeConfig('extra')
        context.dispose()
        waf.dispose()
      }
    `
    const script = `
      const { Worker } = require('worker_threads')
      const code = ${JSON.stringify(workerCode)}
      let remaining = 50
      function next () {
        if (remaining-- === 0) return
        const worker = new Worker(code, { eval: true })
        worker.once('message', () => setTimeout(() => worker.terminate().then(next), remaining % 25))
      }
      next()
    `
    const child = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', timeout: 15000 })
    const fatalLine = (child.stderr || '').split('\n').find(line => /FATAL/.test(line))
    assert.strictEqual(child.status, 0, fatalLine || child.stderr || child.error?.message || `signal: ${child.signal}`)
  })
})
