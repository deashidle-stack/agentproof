/**
 * Data Flow & Privacy Check
 * Analyzes where conversation data goes and privacy implications.
 */

import { readFile, access as fileAccess } from 'fs/promises'
import { join } from 'path'

export async function checkDataFlow(ctx) {
  const findings = []

  if (!ctx.isLocal) {
    findings.push({
      id: 'data-remote-limited',
      title: 'Data flow check requires local access',
      severity: 'info',
      status: 'warn',
    })
    return findings
  }

  try {
    const config = await findConfig(ctx.basePath)
    if (!config) {
      findings.push({
        id: 'data-no-config',
        title: 'Cannot analyze data flow without configuration',
        severity: 'medium',
        status: 'warn',
      })
      return findings
    }

    // Check which LLM providers are configured (data leaves the system)
    const providers = config.models?.providers || {}
    const providerNames = Object.keys(providers)
    
    if (providerNames.length > 0) {
      findings.push({
        id: 'data-llm-providers',
        title: `Data sent to LLM providers: ${providerNames.join(', ')}`,
        description: 'All conversation data is sent to these external API providers for processing.',
        severity: 'info',
        status: 'pass',
        recommendation: 'Review data processing agreements with each LLM provider.',
      })
    }

    // Check for openrouter (data routing through third party)
    const models = config.agents?.defaults?.models || {}
    const openrouterModels = Object.keys(models).filter(m => m.startsWith('openrouter/'))
    if (openrouterModels.length > 0) {
      findings.push({
        id: 'data-openrouter',
        title: `${openrouterModels.length} models route through OpenRouter`,
        description: 'OpenRouter adds a data intermediary between you and the LLM provider.',
        severity: 'medium',
        status: 'warn',
        recommendation: 'Consider direct API connections for sensitive data.',
      })
    }

    // Check channel integrations (where data comes from)
    const channels = config.channels || {}
    const channelList = Object.keys(channels).filter(c => channels[c].enabled !== false)
    
    if (channelList.length > 0) {
      findings.push({
        id: 'data-channels',
        title: `Connected channels: ${channelList.join(', ')}`,
        description: 'The agent receives and processes messages from these platforms.',
        severity: 'info',
        status: 'pass',
      })
    }

    // Check for TTS/voice (additional data flow)
    if (config.talk?.apiKey || config.plugins?.entries?.['voice-call']?.enabled) {
      findings.push({
        id: 'data-voice',
        title: 'Voice/TTS is enabled — audio data flows to speech providers',
        severity: 'low',
        status: 'warn',
        recommendation: 'Ensure voice providers comply with your data privacy requirements.',
      })
    }

    // Check for session/state persistence
    const statePaths = ['.state', '.clawdbot', '.openclaw']
    for (const sp of statePaths) {
      try {
        await fileAccess(join(ctx.basePath, sp))
        findings.push({
          id: `data-state-${sp}`,
          title: `State directory found: ${sp}/`,
          description: 'Conversation history and session data is stored locally.',
          severity: 'info',
          status: 'pass',
          recommendation: 'Ensure state directories are encrypted at rest and excluded from backups to untrusted locations.',
        })
        break
      } catch {}
    }

  } catch (err) {
    findings.push({
      id: 'data-error',
      title: `Data flow analysis error: ${err.message}`,
      severity: 'low',
      status: 'warn',
    })
  }

  return findings
}

async function findConfig(basePath) {
  const paths = ['config/openclaw.json', '.clawdbot/clawdbot.json', '.openclaw/openclaw.json']
  for (const p of paths) {
    try {
      await fileAccess(join(basePath, p))
      return JSON.parse(await readFile(join(basePath, p), 'utf8'))
    } catch {}
  }
  return null
}
