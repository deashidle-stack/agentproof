/**
 * Credential Safety Check
 * Scans for exposed API keys, tokens, and secrets in configuration and files.
 */

import { readFile, readdir, access } from 'fs/promises'
import { join, extname } from 'path'

// Patterns that indicate credential exposure
const SECRET_PATTERNS = [
  { name: 'Anthropic API Key', pattern: /sk-ant-[a-zA-Z0-9_-]{20,}/, severity: 'critical' },
  { name: 'OpenAI API Key', pattern: /sk-[a-zA-Z0-9]{20,}/, severity: 'critical' },
  { name: 'Slack Bot Token', pattern: /xoxb-[0-9]+-[0-9]+-[a-zA-Z0-9]+/, severity: 'critical' },
  { name: 'Slack App Token', pattern: /xapp-[0-9]+-[A-Z0-9]+-[0-9]+-[a-f0-9]+/, severity: 'critical' },
  { name: 'Slack User Token', pattern: /xoxp-[0-9]+-[0-9]+-[a-zA-Z0-9]+/, severity: 'critical' },
  { name: 'Telegram Bot Token', pattern: /[0-9]{8,}:[A-Za-z0-9_-]{35}/, severity: 'critical' },
  { name: 'Twilio Auth Token', pattern: /[a-f0-9]{32}/, severity: 'high', context: 'twilio' },
  { name: 'Supabase Service Key', pattern: /eyJ[a-zA-Z0-9_-]{100,}/, severity: 'high', context: 'supabase' },
  { name: 'Generic API Key', pattern: /(?:api[_-]?key|apikey|secret[_-]?key)\s*[:=]\s*["']?[a-zA-Z0-9_-]{20,}/i, severity: 'high' },
  { name: 'Private Key Block', pattern: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/, severity: 'critical' },
  { name: 'AWS Access Key', pattern: /AKIA[0-9A-Z]{16}/, severity: 'critical' },
  { name: 'GitHub Token', pattern: /gh[ps]_[a-zA-Z0-9]{36,}/, severity: 'critical' },
  { name: 'Google API Key', pattern: /AIza[0-9A-Za-z_-]{35}/, severity: 'high' },
  { name: 'Discord Bot Token', pattern: /[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,}/, severity: 'critical' },
  { name: 'Resend API Key', pattern: /re_[a-zA-Z0-9]{20,}/, severity: 'high', context: 'resend' },
  { name: 'Stripe Secret Key', pattern: /sk_live_[a-zA-Z0-9]{20,}/, severity: 'critical' },
  { name: 'Cloudflare API Token', pattern: /[a-zA-Z0-9_-]{40}/, severity: 'high', context: 'cloudflare' },
  { name: 'Deepgram API Key', pattern: /[a-f0-9]{40}/, severity: 'high', context: 'deepgram' },
]

// Files to scan for secrets
const CONFIG_FILES = [
  'config/openclaw.json',
  '.clawdbot/clawdbot.json',
  '.openclaw/openclaw.json',
  'openclaw.json',
  '.env',
  '.env.local',
  '.env.secrets',
  'docker-compose.yml',
  'docker-compose.yaml',
]

// Files to check for git-ignored status
const SENSITIVE_FILES = ['.env', '.env.secrets', '.env.local']

export async function checkCredentials(ctx) {
  const findings = []

  if (ctx.isLocal) {
    await checkLocalCredentials(ctx, findings)
  } else {
    await checkRemoteCredentials(ctx, findings)
  }

  return findings
}

async function checkLocalCredentials(ctx, findings) {
  // Check if secrets are in config files
  for (const configFile of CONFIG_FILES) {
    const fullPath = join(ctx.basePath, configFile)
    try {
      await access(fullPath)
      const content = await readFile(fullPath, 'utf8')
      
      for (const pat of SECRET_PATTERNS) {
        // Skip context-dependent patterns unless in relevant file
        if (pat.context && !content.toLowerCase().includes(pat.context)) continue
        
        const matches = content.match(pat.pattern)
        if (matches) {
          // Redact the actual value
          const redacted = matches[0].slice(0, 8) + '...' + matches[0].slice(-4)
          
          findings.push({
            id: `cred-exposed-${pat.name.toLowerCase().replace(/\s+/g, '-')}-${configFile.replace(/\//g, '-')}`,
            title: `${pat.name} found in ${configFile}`,
            description: `Detected: ${redacted}. Secrets in config files risk exposure via git, backups, or log leaks.`,
            severity: pat.severity,
            status: 'fail',
            recommendation: 'Move secrets to environment variables. Never store credentials in config files.',
            file: configFile,
          })
        }
      }
    } catch {}
  }

  // Check .gitignore for sensitive files
  try {
    const gitignore = await readFile(join(ctx.basePath, '.gitignore'), 'utf8')
    
    for (const sensitiveFile of SENSITIVE_FILES) {
      try {
        await access(join(ctx.basePath, sensitiveFile))
        // File exists — is it gitignored?
        if (!gitignore.includes(sensitiveFile)) {
          findings.push({
            id: `cred-not-gitignored-${sensitiveFile}`,
            title: `${sensitiveFile} exists but is not in .gitignore`,
            description: 'Sensitive file may be committed to git history.',
            severity: 'critical',
            status: 'fail',
            recommendation: `Add "${sensitiveFile}" to .gitignore and remove from git history.`,
          })
        } else {
          findings.push({
            id: `cred-gitignored-${sensitiveFile}`,
            title: `${sensitiveFile} is properly gitignored`,
            severity: 'info',
            status: 'pass',
          })
        }
      } catch {} // File doesn't exist, skip
    }
  } catch {
    // No .gitignore
    findings.push({
      id: 'cred-no-gitignore',
      title: 'No .gitignore file found',
      description: 'Without .gitignore, sensitive files may be accidentally committed.',
      severity: 'medium',
      status: 'warn',
      recommendation: 'Create a .gitignore that excludes .env, secrets, and state files.',
    })
  }

  // Check if config files are world-readable
  try {
    const { stat } = await import('fs/promises')
    for (const configFile of CONFIG_FILES) {
      try {
        const s = await stat(join(ctx.basePath, configFile))
        const mode = s.mode & 0o777
        if (mode & 0o044) { // Others can read
          findings.push({
            id: `cred-world-readable-${configFile.replace(/\//g, '-')}`,
            title: `${configFile} is world-readable (${mode.toString(8)})`,
            severity: 'medium',
            status: 'warn',
            recommendation: `Run: chmod 600 ${configFile}`,
          })
        }
      } catch {}
    }
  } catch {}

  // If no credential findings, add a pass
  if (findings.filter(f => f.status === 'fail').length === 0) {
    findings.push({
      id: 'cred-no-exposed',
      title: 'No exposed credentials detected in scanned files',
      severity: 'info',
      status: 'pass',
    })
  }
}

async function checkRemoteCredentials(ctx, findings) {
  // Check for common exposed file paths
  const exposedPaths = [
    '/.env',
    '/config/openclaw.json',
    '/.clawdbot/clawdbot.json',
    '/.git/config',
    '/.git/HEAD',
  ]

  for (const path of exposedPaths) {
    try {
      const controller = new AbortController()
      const timeout = setTimeout(() => controller.abort(), 3000)
      
      const res = await fetch(`${ctx.baseUrl}${path}`, {
        signal: controller.signal,
        headers: { 'User-Agent': 'AgentProof/0.1' },
      }).catch(() => null)
      
      clearTimeout(timeout)
      
      if (res?.ok) {
        findings.push({
          id: `cred-remote-exposed-${path.replace(/\//g, '-')}`,
          title: `Sensitive file exposed: ${path}`,
          description: `${path} is publicly accessible. This may leak credentials or configuration.`,
          severity: 'critical',
          status: 'fail',
          recommendation: 'Block access to sensitive files via reverse proxy or firewall.',
        })
      }
    } catch {}
  }

  if (findings.length === 0) {
    findings.push({
      id: 'cred-remote-none-exposed',
      title: 'No sensitive files publicly exposed',
      severity: 'info',
      status: 'pass',
    })
  }
}
