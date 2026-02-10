/**
 * AI-Powered Analysis Check
 * Uses LLM reasoning to identify combinatorial risks and attack narratives
 * that static pattern matching cannot detect.
 * 
 * This is AgentProof's competitive edge — AI analyzing AI.
 */

import { readFile, access as fileAccess, readdir } from 'fs/promises'
import { join } from 'path'

/**
 * Run AI-powered analysis on the deployment.
 * Requires an API key for the LLM provider (set AGENTPROOF_API_KEY or ANTHROPIC_API_KEY).
 * Falls back to heuristic analysis if no API key is available.
 */
export async function checkAiAnalysis(ctx) {
  const findings = []

  if (!ctx.isLocal) {
    findings.push({
      id: 'ai-remote-limited',
      title: 'AI analysis requires local access',
      severity: 'info',
      status: 'warn',
    })
    return findings
  }

  // Gather context for analysis
  const deploymentContext = await gatherContext(ctx)
  
  if (!deploymentContext.config) {
    findings.push({
      id: 'ai-no-config',
      title: 'AI analysis skipped — no configuration found',
      severity: 'info',
      status: 'warn',
    })
    return findings
  }

  // Try LLM-powered analysis first
  const apiKey = process.env.AGENTPROOF_API_KEY || process.env.ANTHROPIC_API_KEY
  
  if (apiKey) {
    const llmFindings = await runLlmAnalysis(deploymentContext, apiKey)
    findings.push(...llmFindings)
  } else {
    // Heuristic fallback — combinatorial risk reasoning without LLM
    const heuristicFindings = runHeuristicAnalysis(deploymentContext)
    findings.push(...heuristicFindings)
  }

  return findings
}

async function gatherContext(ctx) {
  const context = {
    config: null,
    skills: [],
    hasShellAccess: false,
    hasExternalAccess: false,
    channelCount: 0,
    skillCount: 0,
    hasAuth: true,
    runsAsRoot: process.getuid?.() === 0,
    shellScripts: [],
  }

  // Read config
  const configPaths = ['config/openclaw.json', '.clawdbot/clawdbot.json', '.openclaw/openclaw.json']
  for (const p of configPaths) {
    try {
      await fileAccess(join(ctx.basePath, p))
      context.config = JSON.parse(await readFile(join(ctx.basePath, p), 'utf8'))
      break
    } catch {}
  }

  if (!context.config) return context

  // Analyze capabilities
  const config = context.config
  
  // Shell access
  context.hasShellAccess = config.tools?.exec !== false
  
  // Browser access
  context.hasBrowserAccess = config.tools?.browser !== false
  
  // Channel count and DM policies
  const channels = config.channels || {}
  for (const [name, ch] of Object.entries(channels)) {
    if (ch.enabled === false) continue
    context.channelCount++
    const accounts = ch.accounts || {}
    for (const [, acc] of Object.entries(accounts)) {
      if (!acc.dm?.policy || acc.dm.policy !== 'allowlist') {
        context.hasAuth = false
      }
    }
  }

  // Skills
  const skillsDirs = ['skills', 'clawd/skills', '.openclaw/skills']
  for (const dir of skillsDirs) {
    try {
      await fileAccess(join(ctx.basePath, dir))
      const entries = await readdir(join(ctx.basePath, dir), { withFileTypes: true })
      context.skillCount = entries.filter(e => e.isDirectory()).length
      
      // Sample a few skills for analysis
      for (const entry of entries.filter(e => e.isDirectory()).slice(0, 5)) {
        try {
          const skillMd = await readFile(join(ctx.basePath, dir, entry.name, 'SKILL.md'), 'utf8')
          context.skills.push({ name: entry.name, description: skillMd.slice(0, 500) })
        } catch {}
      }
      
      // Find shell scripts
      for (const entry of entries.filter(e => e.isDirectory())) {
        try {
          const files = await readdir(join(ctx.basePath, dir, entry.name), { recursive: true })
          const shells = (Array.isArray(files) ? files : []).filter(f => 
            typeof f === 'string' && (f.endsWith('.sh') || f.endsWith('.bash'))
          )
          if (shells.length > 0) {
            context.shellScripts.push({ skill: entry.name, scripts: shells })
          }
        } catch {}
      }
      
      break
    } catch {}
  }

  // Plugins with external access
  const plugins = config.plugins?.entries || {}
  for (const [name, plugin] of Object.entries(plugins)) {
    if (plugin.enabled && plugin.config?.publicUrl) {
      context.hasExternalAccess = true
    }
  }

  return context
}

async function runLlmAnalysis(ctx, apiKey) {
  const findings = []
  
  const prompt = buildAnalysisPrompt(ctx)
  
  try {
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: 'claude-sonnet-4-20250514',
        max_tokens: 2000,
        messages: [{
          role: 'user',
          content: prompt,
        }],
      }),
    })

    if (!res.ok) {
      const err = await res.text()
      findings.push({
        id: 'ai-llm-error',
        title: `AI analysis unavailable: API returned ${res.status}`,
        severity: 'info',
        status: 'warn',
      })
      return findings
    }

    const data = await res.json()
    const text = data.content?.[0]?.text || ''
    
    // Parse structured findings from LLM response
    const parsed = parseLlmFindings(text)
    findings.push(...parsed)
    
  } catch (err) {
    findings.push({
      id: 'ai-llm-error',
      title: `AI analysis failed: ${err.message}`,
      severity: 'info',
      status: 'warn',
    })
  }

  return findings
}

function buildAnalysisPrompt(ctx) {
  return `You are a security auditor analyzing an AI agent deployment. Analyze this configuration for COMBINATORIAL security risks — vulnerabilities that only exist because of the interaction between multiple settings.

DEPLOYMENT CONTEXT:
- Runs as root: ${ctx.runsAsRoot}
- Shell execution enabled: ${ctx.hasShellAccess}
- Browser access: ${ctx.hasBrowserAccess}
- Connected channels: ${ctx.channelCount}
- DM restricted to allowlist: ${ctx.hasAuth}
- Skills installed: ${ctx.skillCount}
- Shell scripts in skills: ${ctx.shellScripts.map(s => `${s.skill}: ${s.scripts.join(', ')}`).join('; ') || 'none'}
- External webhook endpoints: ${ctx.hasExternalAccess}

Respond with a JSON array of findings. Each finding MUST have:
- id: unique string (e.g., "ai-combo-shell-dm")
- title: one-line summary
- description: 2-3 sentences explaining the combinatorial risk
- severity: "critical" | "high" | "medium" | "low"
- status: "fail" for real risks, "warn" for potential risks
- attack_narrative: How an attacker would exploit this (2-3 sentences)
- recommendation: Specific fix

Focus on COMBINATIONS, not individual issues. Example: "Shell access + open DMs = anyone can execute code via DM."
Output ONLY the JSON array, nothing else. Maximum 5 findings.`
}

function parseLlmFindings(text) {
  try {
    // Extract JSON from response (handle markdown code blocks)
    const jsonMatch = text.match(/\[[\s\S]*\]/)
    if (!jsonMatch) return []
    
    const parsed = JSON.parse(jsonMatch[0])
    return parsed.map(f => ({
      id: f.id || 'ai-finding',
      title: `🤖 ${f.title}`,
      description: f.description + (f.attack_narrative ? `\n\n📋 Attack narrative: ${f.attack_narrative}` : ''),
      severity: ['critical', 'high', 'medium', 'low'].includes(f.severity) ? f.severity : 'medium',
      status: f.status === 'fail' ? 'fail' : 'warn',
      recommendation: f.recommendation,
    }))
  } catch {
    return [{
      id: 'ai-parse-error',
      title: 'AI analysis returned unparseable results',
      severity: 'info',
      status: 'warn',
    }]
  }
}

/**
 * Heuristic fallback — combinatorial risk analysis without LLM.
 * Identifies dangerous COMBINATIONS of settings.
 */
function runHeuristicAnalysis(ctx) {
  const findings = []
  const risks = []

  // Combo: Shell + Open DMs = remote code execution via DM
  if (ctx.hasShellAccess && !ctx.hasAuth) {
    risks.push({
      id: 'ai-combo-shell-open-dm',
      title: '🤖 Shell access + open DMs = remote code execution risk',
      description: 'Anyone who can DM this agent can potentially execute shell commands. The agent has shell access and DM policy is not restricted to an allowlist. An attacker could craft messages that trick the agent into running arbitrary commands.',
      severity: 'critical',
      status: 'fail',
      recommendation: 'Either restrict DMs to an allowlist OR disable shell execution. Both open simultaneously is extremely dangerous.',
    })
  }

  // Combo: Shell + Many Skills + No Root
  if (ctx.hasShellAccess && ctx.skillCount > 30 && !ctx.runsAsRoot) {
    risks.push({
      id: 'ai-combo-skills-shell',
      title: `🤖 ${ctx.skillCount} skills + shell access = large attack surface`,
      description: `With ${ctx.skillCount} skills and shell execution, the agent has a wide attack surface. Each skill is a potential prompt injection vector that could lead to shell command execution. The good news: the agent is not running as root.`,
      severity: 'high',
      status: 'warn',
      recommendation: `Review whether all ${ctx.skillCount} skills are necessary. Remove unused skills to reduce attack surface.`,
    })
  }

  // Combo: External webhook + no signature verification
  if (ctx.hasExternalAccess && ctx.hasShellAccess) {
    risks.push({
      id: 'ai-combo-webhook-shell',
      title: '🤖 External webhooks + shell access = inbound attack vector',
      description: 'The deployment exposes webhook endpoints and has shell access enabled. If a webhook lacks proper authentication, an external attacker could trigger agent actions that execute shell commands.',
      severity: 'high',
      status: 'warn',
      recommendation: 'Ensure all webhook endpoints verify request signatures. Consider disabling shell access if not strictly needed.',
    })
  }

  // Combo: Multiple channels + no auth = wide open
  if (ctx.channelCount > 2 && !ctx.hasAuth) {
    risks.push({
      id: 'ai-combo-channels-no-auth',
      title: `🤖 ${ctx.channelCount} channels + open access = multiplied exposure`,
      description: `Agent is connected to ${ctx.channelCount} channels without DM restrictions. Each channel is an attack vector. The more channels, the more ways an attacker can reach the agent.`,
      severity: 'medium',
      status: 'warn',
      recommendation: 'Apply allowlist DM policies on all channels. Restrict to known users.',
    })
  }

  // Combo: Shell scripts in skills + shell access = code execution via skill
  if (ctx.shellScripts.length > 0 && ctx.hasShellAccess) {
    const scriptList = ctx.shellScripts.map(s => s.skill).join(', ')
    risks.push({
      id: 'ai-combo-skill-scripts',
      title: `🤖 Shell scripts in skills (${scriptList}) + shell access enabled`,
      description: `Skills with shell scripts can be triggered by the agent during normal operation. Combined with shell execution permission, a compromised or malicious skill could execute arbitrary code. Skills with scripts: ${scriptList}.`,
      severity: 'medium',
      status: 'warn',
      recommendation: 'Audit all shell scripts in skills. Consider sandboxing or removing unnecessary scripts.',
    })
  }

  // Combo: Browser + shell = full system access
  if (ctx.hasBrowserAccess && ctx.hasShellAccess) {
    risks.push({
      id: 'ai-combo-browser-shell',
      title: '🤖 Browser control + shell access = dual attack surface',
      description: 'The agent can both browse the web and execute shell commands. A prompt injection via web content could lead to shell command execution. This is a powerful combination that should be carefully controlled.',
      severity: 'medium',
      status: 'warn',
      recommendation: 'If both browser and shell are needed, ensure the agent has strong prompt injection defenses. Consider running browser operations in a separate, restricted agent.',
    })
  }

  // Overall blast radius assessment
  if (risks.length > 0) {
    const criticalCount = risks.filter(r => r.severity === 'critical').length
    const highCount = risks.filter(r => r.severity === 'high').length
    
    findings.push({
      id: 'ai-blast-radius',
      title: `🤖 Blast radius: ${criticalCount > 0 ? 'FULL COMPROMISE POSSIBLE' : highCount > 0 ? 'Significant exposure' : 'Moderate risk'}`,
      description: `AI analysis found ${risks.length} combinatorial risks (${criticalCount} critical, ${highCount} high). ${criticalCount > 0 ? 'An attacker could achieve full system compromise through the identified attack chains.' : 'Multiple attack paths exist but are mitigated by some controls.'}`,
      severity: criticalCount > 0 ? 'critical' : highCount > 0 ? 'high' : 'medium',
      status: criticalCount > 0 ? 'fail' : 'warn',
    })
  }

  findings.push(...risks)
  return findings
}
