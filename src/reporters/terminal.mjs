/**
 * Terminal Reporter
 * Beautiful, scannable terminal output for scan results.
 */

const COLORS = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  bgRed: '\x1b[41m',
  bgGreen: '\x1b[42m',
  bgYellow: '\x1b[43m',
  bgBlue: '\x1b[44m',
}

function c(color, text) {
  return `${COLORS[color]}${text}${COLORS.reset}`
}

const SEVERITY_STYLE = {
  critical: { icon: '🔴', color: 'red', label: 'CRITICAL' },
  high:     { icon: '🟠', color: 'yellow', label: 'HIGH' },
  medium:   { icon: '🟡', color: 'yellow', label: 'MEDIUM' },
  low:      { icon: '🔵', color: 'blue', label: 'LOW' },
  info:     { icon: '⚪', color: 'dim', label: 'INFO' },
}

const STATUS_ICON = {
  pass: '✅',
  fail: '❌',
  warn: '⚠️',
}

const GRADE_STYLE = {
  A: { color: 'green', emoji: '🛡️' },
  B: { color: 'green', emoji: '✅' },
  C: { color: 'yellow', emoji: '⚠️' },
  D: { color: 'red', emoji: '🔶' },
  F: { color: 'red', emoji: '🚨' },
}

export function formatTerminal(results, options = {}) {
  const { noColor } = options
  const p = noColor ? (_, text) => text : c

  // Header
  console.log('')
  console.log(p('bold', '  ╔═══════════════════════════════════════════════════╗'))
  console.log(p('bold', '  ║') + p('cyan', '  🔍 AgentProof Security Scan Report             ') + p('bold', '║'))
  console.log(p('bold', '  ╚═══════════════════════════════════════════════════╝'))
  console.log('')

  // Overall Score
  const grade = GRADE_STYLE[results.grade] || GRADE_STYLE.F
  const scoreBar = renderScoreBar(results.score, noColor)
  
  console.log(`  ${grade.emoji} ${p('bold', 'Score:')} ${p(grade.color, `${results.score}/100`)} ${p('bold', `(Grade ${results.grade})`)}`)
  console.log(`  ${scoreBar}`)
  console.log(`  ${p('dim', `Target: ${results.target}`)}`)
  console.log(`  ${p('dim', `Time: ${results.timestamp}`)}`)
  console.log('')

  // Summary
  const s = results.summary
  console.log(`  ${p('bold', 'Summary:')} ${s.total} checks — ${p('green', `${s.passed} passed`)} · ${p('red', `${s.failed} failed`)} · ${p('red', `${s.critical} critical`)} · ${p('yellow', `${s.high} high`)} · ${p('yellow', `${s.medium} medium`)} · ${p('blue', `${s.low} low`)}`)
  console.log('')

  // Category breakdown
  console.log(p('bold', '  ┌─ Categories ─────────────────────────────────────┐'))
  
  for (const [key, cat] of Object.entries(results.categories)) {
    const catScore = cat.score ?? 0
    const catGrade = scoreToGrade(catScore)
    const catStyle = GRADE_STYLE[catGrade] || GRADE_STYLE.F
    const bar = renderMiniBar(catScore, noColor)
    
    console.log(`  │ ${catStyle.emoji} ${p('bold', cat.label.padEnd(30))} ${bar} ${p(catStyle.color, String(catScore).padStart(3))}/100  │`)
  }
  
  console.log(p('bold', '  └─────────────────────────────────────────────────┘'))
  console.log('')

  // Findings by severity
  const criticals = results.findings.filter(f => f.severity === 'critical' && f.status !== 'pass')
  const highs = results.findings.filter(f => f.severity === 'high' && f.status !== 'pass')
  const mediums = results.findings.filter(f => f.severity === 'medium' && f.status !== 'pass')
  const lows = results.findings.filter(f => f.severity === 'low' && f.status !== 'pass')
  const passes = results.findings.filter(f => f.status === 'pass')

  if (criticals.length > 0) {
    console.log(p('red', p('bold', `  🔴 CRITICAL (${criticals.length})`)))
    printFindings(criticals, p)
  }

  if (highs.length > 0) {
    console.log(p('yellow', p('bold', `  🟠 HIGH (${highs.length})`)))
    printFindings(highs, p)
  }

  if (mediums.length > 0) {
    console.log(p('yellow', p('bold', `  🟡 MEDIUM (${mediums.length})`)))
    printFindings(mediums, p)
  }

  if (lows.length > 0) {
    console.log(p('blue', p('bold', `  🔵 LOW (${lows.length})`)))
    printFindings(lows, p)
  }

  // Passed checks (collapsed)
  if (passes.length > 0) {
    console.log(p('green', `  ✅ PASSED (${passes.length})`))
    for (const f of passes) {
      console.log(p('dim', `     ✓ ${f.title}`))
    }
    console.log('')
  }

  // Footer
  console.log(p('dim', '  ─────────────────────────────────────────────────'))
  console.log(p('dim', `  AgentProof v${results.version} — https://deveras.no/agentproof`))
  console.log(p('dim', '  Trust, verified. 🛡️'))
  console.log('')
}

function printFindings(findings, p) {
  for (const f of findings) {
    const icon = STATUS_ICON[f.status] || '•'
    console.log(`     ${icon} ${f.title}`)
    if (f.description) console.log(p('dim', `        ${f.description}`))
    if (f.recommendation) console.log(p('cyan', `        → ${f.recommendation}`))
  }
  console.log('')
}

function renderScoreBar(score, noColor) {
  const width = 30
  const filled = Math.round((score / 100) * width)
  const empty = width - filled
  
  const color = score >= 80 ? 'green' : score >= 60 ? 'yellow' : 'red'
  
  if (noColor) {
    return `[${'█'.repeat(filled)}${'░'.repeat(empty)}]`
  }
  
  return `[${COLORS[color]}${'█'.repeat(filled)}${COLORS.dim}${'░'.repeat(empty)}${COLORS.reset}]`
}

function renderMiniBar(score, noColor) {
  const width = 10
  const filled = Math.round((score / 100) * width)
  const empty = width - filled
  
  if (noColor) {
    return `${'▓'.repeat(filled)}${'░'.repeat(empty)}`
  }
  
  const color = score >= 80 ? 'green' : score >= 60 ? 'yellow' : 'red'
  return `${COLORS[color]}${'▓'.repeat(filled)}${COLORS.dim}${'░'.repeat(empty)}${COLORS.reset}`
}

function scoreToGrade(score) {
  if (score >= 90) return 'A'
  if (score >= 80) return 'B'
  if (score >= 70) return 'C'
  if (score >= 50) return 'D'
  return 'F'
}
