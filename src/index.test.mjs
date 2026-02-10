/**
 * AgentProof Scanner Tests
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { scan } from './index.mjs'
import { join } from 'path'

describe('AgentProof Scanner', () => {
  it('scans a local directory and returns results', async () => {
    const results = await scan('/home/node/clawd')
    
    assert.ok(results.score >= 0 && results.score <= 100, `Score ${results.score} out of range`)
    assert.ok(['A', 'B', 'C', 'D', 'F'].includes(results.grade), `Invalid grade: ${results.grade}`)
    assert.ok(results.findings.length > 0, 'Should have findings')
    assert.ok(results.categories.config, 'Should have config category')
    assert.ok(results.categories.credentials, 'Should have credentials category')
    assert.ok(results.categories.network, 'Should have network category')
    assert.ok(results.categories.permissions, 'Should have permissions category')
    assert.ok(results.categories.skills, 'Should have skills category')
    assert.ok(results.categories['data-flow'], 'Should have data-flow category')
    assert.equal(results.target, '/home/node/clawd')
    assert.equal(results.isRemote, false)
    assert.ok(results.timestamp)
  })

  it('returns correct summary counts', async () => {
    const results = await scan('/home/node/clawd')
    
    const { summary } = results
    assert.equal(summary.total, results.findings.length)
    assert.equal(summary.passed + summary.failed, 
      results.findings.filter(f => f.status === 'pass').length + results.findings.filter(f => f.status === 'fail').length,
      'passed + failed should match filtered counts')
    assert.ok(summary.passed >= 0)
    assert.ok(summary.failed >= 0)
  })

  it('category scores are between 0 and 100', async () => {
    const results = await scan('/home/node/clawd')
    
    for (const [key, cat] of Object.entries(results.categories)) {
      assert.ok(cat.score >= 0 && cat.score <= 100, `${key} score ${cat.score} out of range`)
      assert.ok(cat.label, `${key} should have a label`)
      assert.ok(cat.weight > 0, `${key} should have a weight`)
    }
  })

  it('findings are sorted by severity', async () => {
    const results = await scan('/home/node/clawd')
    const ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
    
    for (let i = 1; i < results.findings.length; i++) {
      assert.ok(
        ORDER[results.findings[i].severity] >= ORDER[results.findings[i - 1].severity],
        `Finding ${i} (${results.findings[i].severity}) should not come before ${results.findings[i - 1].severity}`
      )
    }
  })

  it('detects real security issues in our own deployment', async () => {
    const results = await scan('/home/node/clawd')
    
    // We know our config has tokens in it
    const criticalFindings = results.findings.filter(f => f.severity === 'critical')
    assert.ok(criticalFindings.length > 0, 'Should find critical issues in our config')
    
    // Should detect Slack tokens
    const slackToken = results.findings.find(f => f.id?.includes('slack'))
    assert.ok(slackToken, 'Should detect Slack token in config')
  })

  it('runs only specific checks when requested', async () => {
    const results = await scan('/home/node/clawd', { checks: ['config'] })
    
    assert.ok(results.categories.config, 'Should have config category')
    assert.equal(Object.keys(results.categories).length, 1, 'Should only have one category')
  })

  it('handles non-existent target gracefully', async () => {
    const results = await scan('/tmp/nonexistent-dir-agentproof-test')
    
    // Should complete without throwing
    assert.ok(results.score >= 0)
    assert.ok(results.findings.length > 0)
  })

  it('detects remote vs local targets', async () => {
    const localResult = await scan('/tmp')
    assert.equal(localResult.isRemote, false)
    
    // Remote scan should work (even if target is unreachable)
    const remoteResult = await scan('https://localhost:99999')
    assert.equal(remoteResult.isRemote, true)
  })
})
