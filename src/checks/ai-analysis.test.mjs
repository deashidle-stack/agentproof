/**
 * AI Analysis Check Tests
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { checkAiAnalysis } from './ai-analysis.mjs'

describe('AI Analysis Check', () => {
  it('runs heuristic analysis on our deployment', async () => {
    const ctx = {
      target: '/home/node/clawd',
      isLocal: true,
      isRemote: false,
      basePath: '/home/node/clawd',
    }
    
    const findings = await checkAiAnalysis(ctx)
    
    assert.ok(findings.length > 0, 'Should produce findings')
    
    // Should find combinatorial risks (we have shell + many skills)
    const aiFindings = findings.filter(f => f.id.startsWith('ai-'))
    assert.ok(aiFindings.length > 0, 'Should have AI-prefixed findings')
  })

  it('detects shell + skills combination risk', async () => {
    const ctx = {
      target: '/home/node/clawd',
      isLocal: true,
      isRemote: false,
      basePath: '/home/node/clawd',
    }
    
    const findings = await checkAiAnalysis(ctx)
    
    const shellSkills = findings.find(f => f.id === 'ai-combo-skills-shell')
    assert.ok(shellSkills, 'Should detect shell + skills combo')
    assert.ok(shellSkills.title.includes('🤖'), 'AI findings should have robot emoji')
  })

  it('produces blast radius assessment', async () => {
    const ctx = {
      target: '/home/node/clawd',
      isLocal: true,
      isRemote: false,
      basePath: '/home/node/clawd',
    }
    
    const findings = await checkAiAnalysis(ctx)
    
    const blastRadius = findings.find(f => f.id === 'ai-blast-radius')
    assert.ok(blastRadius, 'Should have blast radius assessment')
  })

  it('returns limited findings for remote targets', async () => {
    const ctx = {
      target: 'https://example.com',
      isLocal: false,
      isRemote: true,
      baseUrl: 'https://example.com',
    }
    
    const findings = await checkAiAnalysis(ctx)
    
    assert.ok(findings.length > 0)
    assert.equal(findings[0].id, 'ai-remote-limited')
  })

  it('handles nonexistent directory gracefully', async () => {
    const ctx = {
      target: '/tmp/nonexistent-agentproof-test',
      isLocal: true,
      isRemote: false,
      basePath: '/tmp/nonexistent-agentproof-test',
    }
    
    const findings = await checkAiAnalysis(ctx)
    
    // Should not throw, should return some findings
    assert.ok(findings.length > 0)
  })
})
