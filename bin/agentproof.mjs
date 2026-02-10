#!/usr/bin/env node
/**
 * AgentProof CLI — Security scanner for AI agent deployments
 * Usage: agentproof scan [target] [options]
 * 
 * Deveras AI Truth Stack — Trust, verified.
 */

import { scan } from '../src/index.mjs'
import { formatTerminal } from '../src/reporters/terminal.mjs'

const HELP = `
  ╔═══════════════════════════════════════════╗
  ║  AgentProof — AI Agent Security Scanner   ║
  ║  Trust, verified.                         ║
  ╚═══════════════════════════════════════════╝

  Usage:
    agentproof scan [target]     Scan an AI agent deployment
    agentproof scan .            Scan local directory
    agentproof scan <url>        Scan remote instance
    agentproof --help            Show this help
    agentproof --version         Show version

  Options:
    --format json|terminal       Output format (default: terminal)
    --severity low|medium|high   Minimum severity to report (default: low)
    --checks <list>              Comma-separated checks to run (default: all)
    --no-color                   Disable colored output
    --compact                    Minimal JSON output (use with --format json)

  Checks:
    config       Configuration security (auth, TLS, CORS)
    credentials  Credential storage and exposure
    network      Network posture and exposure
    permissions  Permission scope and access control
    skills       Skill/plugin security analysis
    data-flow    Data flow and privacy analysis
    ai-analysis  AI-powered combinatorial threat analysis 🤖

  Environment:
    ANTHROPIC_API_KEY             Enable AI-powered deep analysis (optional)
    AGENTPROOF_API_KEY            Same, takes priority over ANTHROPIC_API_KEY

  Examples:
    agentproof scan .
    agentproof scan https://my-agent.railway.app
    agentproof scan . --format json
    agentproof scan . --format json --compact
    agentproof scan . --checks config,credentials
    agentproof scan . --checks ai-analysis

  https://deveras.no/agentproof
`

const args = process.argv.slice(2)
const command = args[0]

// Parse flags
const flags = {}
for (let i = 1; i < args.length; i++) {
  if (args[i].startsWith('--')) {
    const key = args[i].slice(2)
    if (key === 'no-color') { flags.noColor = true; continue }
    flags[key] = args[i + 1] || true
    i++
  }
}

if (!command || command === '--help' || command === '-h') {
  console.log(HELP)
  process.exit(0)
}

if (command === '--version' || command === '-v') {
  const pkg = JSON.parse(await import('fs').then(f => f.promises.readFile(new URL('../package.json', import.meta.url), 'utf8')))
  console.log(`agentproof v${pkg.version}`)
  process.exit(0)
}

if (command === 'scan') {
  const target = args[1] || '.'
  
  try {
    const results = await scan(target, {
      checks: flags.checks?.split(','),
      minSeverity: flags.severity || 'low',
    })

    if (flags.format === 'json') {
      console.log(JSON.stringify(results, null, 2))
    } else {
      formatTerminal(results, { noColor: flags.noColor })
    }

    // Exit code: 0 if score >= 70, 1 if < 70
    process.exit(results.score >= 70 ? 0 : 1)
  } catch (err) {
    console.error(`\n  ❌ Scan failed: ${err.message}\n`)
    if (flags.verbose) console.error(err.stack)
    process.exit(2)
  }
} else {
  console.error(`  Unknown command: ${command}\n  Run 'agentproof --help' for usage.`)
  process.exit(1)
}
