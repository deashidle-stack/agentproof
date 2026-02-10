/**
 * Configuration Security Check
 * Audits OpenClaw/AI agent configuration for security issues.
 */

import { readFile, access } from 'fs/promises'
import { join } from 'path'

const CONFIG_PATHS = [
  'config/openclaw.json',
  '.clawdbot/clawdbot.json',
  '.openclaw/openclaw.json',
  'openclaw.json',
]

export async function checkConfig(ctx) {
  const findings = []

  if (ctx.isLocal) {
    await checkLocalConfig(ctx, findings)
  } else {
    await checkRemoteConfig(ctx, findings)
  }

  return findings
}

async function checkLocalConfig(ctx, findings) {
  // Find config file
  let configPath = null
  let config = null

  for (const p of CONFIG_PATHS) {
    const full = join(ctx.basePath, p)
    try {
      await access(full)
      const raw = await readFile(full, 'utf8')
      config = JSON.parse(raw)
      configPath = p
      break
    } catch {}
  }

  if (!config) {
    findings.push({
      id: 'config-not-found',
      title: 'No configuration file found',
      description: 'Could not locate OpenClaw configuration. Looked in: ' + CONFIG_PATHS.join(', '),
      severity: 'medium',
      status: 'warn',
      recommendation: 'Ensure configuration exists and is properly structured.',
    })
    return
  }

  findings.push({
    id: 'config-found',
    title: `Configuration found: ${configPath}`,
    severity: 'info',
    status: 'pass',
  })

  // Check authentication
  const channels = config.channels || {}
  for (const [channelName, channelConfig] of Object.entries(channels)) {
    const accounts = channelConfig.accounts || {}
    
    for (const [accountName, account] of Object.entries(accounts)) {
      // Check DM policy
      const dmPolicy = account.dm?.policy
      if (!dmPolicy || dmPolicy !== 'allowlist') {
        findings.push({
          id: `config-dm-open-${channelName}-${accountName}`,
          title: `DM policy is open on ${channelName}/${accountName}`,
          description: 'Anyone can send DMs to this agent. Consider restricting to an allowlist.',
          severity: 'high',
          status: 'fail',
          recommendation: 'Set dm.policy to "allowlist" and specify allowed users.',
        })
      } else {
        findings.push({
          id: `config-dm-restricted-${channelName}-${accountName}`,
          title: `DM policy is restricted on ${channelName}/${accountName}`,
          severity: 'info',
          status: 'pass',
        })
      }

      // Check group policy
      const groupPolicy = account.groupPolicy || channelConfig.groupPolicy
      if (!groupPolicy || groupPolicy === 'open') {
        findings.push({
          id: `config-group-open-${channelName}-${accountName}`,
          title: `Group policy is open on ${channelName}/${accountName}`,
          description: 'Agent responds in all group channels without restriction.',
          severity: 'medium',
          status: 'warn',
          recommendation: 'Set groupPolicy to "allowlist" and whitelist specific channels.',
        })
      }
    }
  }

  // Check heartbeat (indicator of unmonitored agent)
  const heartbeat = config.agents?.defaults?.heartbeat
  if (!heartbeat?.every) {
    findings.push({
      id: 'config-no-heartbeat',
      title: 'No heartbeat configured',
      description: 'Agent has no periodic health check. It could be running unmonitored.',
      severity: 'low',
      status: 'warn',
      recommendation: 'Configure a heartbeat interval for periodic status checks.',
    })
  }

  // Check context window (common misconfiguration)
  const contextWindow = config.models?.providers?.anthropic?.models?.[0]?.contextWindow
    || config.agents?.defaults?.model?.contextWindow
  // (informational only)

  // Check gateway port binding
  const gatewayPort = config.gateway?.port
  if (gatewayPort && !config.gateway?.bind) {
    findings.push({
      id: 'config-gateway-bind',
      title: 'Gateway port configured without explicit bind address',
      description: `Gateway on port ${gatewayPort} may be accessible externally if not firewalled.`,
      severity: 'medium',
      status: 'warn',
      recommendation: 'Set gateway.bind to "127.0.0.1" or "loopback" to restrict access.',
    })
  }

  // Check for voice-call / external plugins
  const plugins = config.plugins?.entries || {}
  for (const [pluginName, pluginConfig] of Object.entries(plugins)) {
    if (pluginConfig.enabled && pluginConfig.config?.publicUrl) {
      findings.push({
        id: `config-plugin-public-${pluginName}`,
        title: `Plugin "${pluginName}" has a public URL endpoint`,
        description: `Public URL: ${pluginConfig.config.publicUrl}`,
        severity: 'low',
        status: 'warn',
        recommendation: 'Ensure the public endpoint has proper authentication and rate limiting.',
      })
    }
    
    // Check for signature verification skipping
    if (pluginConfig.config?.skipSignatureVerification) {
      findings.push({
        id: `config-plugin-no-sig-${pluginName}`,
        title: `Plugin "${pluginName}" skips signature verification`,
        description: 'Webhook signatures are not verified. An attacker could send forged requests.',
        severity: 'high',
        status: 'fail',
        recommendation: 'Enable signature verification for webhook security.',
      })
    }
  }

  // Check if tools/commands are overly permissive
  const commands = config.commands || {}
  if (commands.restart === true) {
    findings.push({
      id: 'config-restart-enabled',
      title: 'Remote restart enabled via commands',
      severity: 'low',
      status: 'warn',
      recommendation: 'Consider whether chat-triggered restart is necessary.',
    })
  }
}

async function checkRemoteConfig(ctx, findings) {
  // For remote scans, we can only check what's externally visible
  findings.push({
    id: 'config-remote-limited',
    title: 'Remote scan: configuration checks are limited',
    description: 'Full configuration audit requires local access. Remote scan checks public exposure only.',
    severity: 'info',
    status: 'warn',
  })

  // Try to detect exposed gateway
  try {
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), 5000)
    
    const res = await fetch(`${ctx.baseUrl}/health`, { 
      signal: controller.signal,
      headers: { 'User-Agent': 'AgentProof/0.1' }
    }).catch(() => null)
    
    clearTimeout(timeout)
    
    if (res?.ok) {
      findings.push({
        id: 'config-health-exposed',
        title: 'Health endpoint is publicly accessible',
        description: 'The /health endpoint responds to unauthenticated requests.',
        severity: 'low',
        status: 'warn',
        recommendation: 'Consider whether the health endpoint should be public.',
      })
    }
  } catch {}
}
