/**
 * AgentProof Scanner Core
 * Runs all security checks against a target and produces a scored report.
 */

import { checkConfig } from './checks/config.mjs'
import { checkCredentials } from './checks/credentials.mjs'
import { checkNetwork } from './checks/network.mjs'
import { checkPermissions } from './checks/permissions.mjs'
import { checkSkills } from './checks/skills.mjs'
import { checkDataFlow } from './checks/data-flow.mjs'
import { checkAiAnalysis } from './checks/ai-analysis.mjs'

const ALL_CHECKS = {
  config: { fn: checkConfig, weight: 20, label: 'Configuration Security' },
  credentials: { fn: checkCredentials, weight: 25, label: 'Credential Safety' },
  network: { fn: checkNetwork, weight: 12, label: 'Network Posture' },
  permissions: { fn: checkPermissions, weight: 12, label: 'Permission Scope' },
  skills: { fn: checkSkills, weight: 8, label: 'Skill/Plugin Security' },
  'data-flow': { fn: checkDataFlow, weight: 5, label: 'Data Flow & Privacy' },
  'ai-analysis': { fn: checkAiAnalysis, weight: 18, label: 'AI Threat Analysis 🤖' },
}

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

/**
 * Run a security scan against a target.
 * @param {string} target — Path or URL to scan
 * @param {object} options — { checks?: string[], minSeverity?: string }
 * @returns {object} — { score, grade, findings, categories, target, timestamp }
 */
export async function scan(target, options = {}) {
  const { checks: requestedChecks, minSeverity = 'low' } = options
  const isRemote = target.startsWith('http://') || target.startsWith('https://')
  const isLocal = !isRemote

  const context = {
    target,
    isRemote,
    isLocal,
    basePath: isLocal ? (await import('path')).resolve(target) : null,
    baseUrl: isRemote ? target.replace(/\/$/, '') : null,
  }

  // Select checks to run
  const checksToRun = requestedChecks
    ? Object.entries(ALL_CHECKS).filter(([k]) => requestedChecks.includes(k))
    : Object.entries(ALL_CHECKS)

  // Run all checks
  const allFindings = []
  const categories = {}

  for (const [key, check] of checksToRun) {
    try {
      const findings = await check.fn(context)
      const filtered = findings.filter(f => 
        f.status === 'pass' || SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[minSeverity]
      )
      
      categories[key] = {
        label: check.label,
        weight: check.weight,
        findings: filtered,
        score: calculateCategoryScore(filtered),
        passed: filtered.filter(f => f.status === 'pass').length,
        warned: filtered.filter(f => f.status === 'warn').length,
        failed: filtered.filter(f => f.status === 'fail').length,
      }
      
      allFindings.push(...filtered.map(f => ({ ...f, category: key })))
    } catch (err) {
      categories[key] = {
        label: check.label,
        weight: check.weight,
        findings: [{ id: `${key}-error`, title: `Check failed: ${err.message}`, severity: 'medium', status: 'warn' }],
        score: 50,
        error: err.message,
      }
    }
  }

  // Calculate weighted overall score
  const totalWeight = checksToRun.reduce((sum, [, c]) => sum + c.weight, 0)
  const weightedScore = checksToRun.reduce((sum, [key, check]) => {
    return sum + (categories[key]?.score || 50) * (check.weight / totalWeight)
  }, 0)

  const score = Math.round(weightedScore)
  const grade = scoreToGrade(score)

  return {
    score,
    grade,
    target,
    isRemote,
    timestamp: new Date().toISOString(),
    version: '0.1.0',
    findings: allFindings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]),
    categories,
    summary: {
      total: allFindings.length,
      critical: allFindings.filter(f => f.severity === 'critical').length,
      high: allFindings.filter(f => f.severity === 'high').length,
      medium: allFindings.filter(f => f.severity === 'medium').length,
      low: allFindings.filter(f => f.severity === 'low').length,
      passed: allFindings.filter(f => f.status === 'pass').length,
      failed: allFindings.filter(f => f.status === 'fail').length,
    },
  }
}

function calculateCategoryScore(findings) {
  if (findings.length === 0) return 100
  
  const penalties = { critical: 30, high: 15, medium: 7, low: 3, info: 0 }
  const totalPenalty = findings
    .filter(f => f.status === 'fail' || f.status === 'warn')
    .reduce((sum, f) => sum + (penalties[f.severity] || 0), 0)
  
  return Math.max(0, Math.min(100, 100 - totalPenalty))
}

function scoreToGrade(score) {
  if (score >= 90) return 'A'
  if (score >= 80) return 'B'
  if (score >= 70) return 'C'
  if (score >= 50) return 'D'
  return 'F'
}
