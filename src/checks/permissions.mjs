/**
 * Permission Scope Check
 * Analyzes what the AI agent has access to.
 */

import { readFile, access as fileAccess } from 'fs/promises'
import { join } from 'path'

export async function checkPermissions(ctx) {
  const findings = []

  if (!ctx.isLocal) {
    findings.push({
      id: 'perm-remote-limited',
      title: 'Permission check requires local access',
      severity: 'info',
      status: 'warn',
    })
    return findings
  }

  // Check if agent runs as root
  if (process.getuid && process.getuid() === 0) {
    findings.push({
      id: 'perm-root',
      title: 'Agent process is running as root',
      description: 'Running as root gives the AI full system access. Any compromise = full takeover.',
      severity: 'critical',
      status: 'fail',
      recommendation: 'Run the agent as a non-root user with minimal permissions.',
    })
  } else {
    findings.push({
      id: 'perm-non-root',
      title: 'Agent is running as non-root user',
      severity: 'info',
      status: 'pass',
    })
  }

  // Check workspace write access scope
  try {
    const config = await findConfig(ctx.basePath)
    if (config) {
      const workspace = config.agents?.defaults?.workspace || config.agents?.list?.[0]?.workspace
      if (workspace) {
        findings.push({
          id: 'perm-workspace',
          title: `Agent workspace: ${workspace}`,
          description: 'The agent has read/write access to this directory tree.',
          severity: workspace === '/' || workspace === '/home' ? 'high' : 'info',
          status: workspace === '/' || workspace === '/home' ? 'fail' : 'pass',
          recommendation: workspace === '/' ? 'Restrict workspace to a specific directory.' : undefined,
        })
      }

      // Check tool permissions
      const tools = config.tools || {}
      const toolList = []
      
      if (tools.exec !== false) toolList.push('shell execution')
      if (tools.browser !== false) toolList.push('browser control')
      if (tools.agentToAgent?.enabled) toolList.push('agent-to-agent communication')
      
      if (toolList.length > 0) {
        findings.push({
          id: 'perm-tools',
          title: `Agent has access to: ${toolList.join(', ')}`,
          description: 'These capabilities determine what the agent can do on the system.',
          severity: toolList.includes('shell execution') ? 'medium' : 'low',
          status: 'warn',
          recommendation: 'Review whether all tool permissions are necessary for the agent\'s purpose.',
        })
      }

      // Check subagent permissions
      const agents = config.agents?.list || []
      const subagentCapable = agents.filter(a => a.subagents?.allowAgents?.length > 0)
      if (subagentCapable.length > 0) {
        findings.push({
          id: 'perm-subagents',
          title: `${subagentCapable.length} agent(s) can spawn sub-agents`,
          description: 'Sub-agents inherit the parent\'s permissions. This multiplies the attack surface.',
          severity: 'low',
          status: 'warn',
        })
      }

      // Check number of agents
      if (agents.length > 1) {
        findings.push({
          id: 'perm-multi-agent',
          title: `${agents.length} agents configured`,
          severity: 'info',
          status: 'pass',
        })
      }
    }
  } catch {}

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
