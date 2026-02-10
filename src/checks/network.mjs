/**
 * Network Posture Check
 * Analyzes network exposure of AI agent deployments.
 */

export async function checkNetwork(ctx) {
  const findings = []

  if (ctx.isRemote) {
    await checkRemoteNetwork(ctx, findings)
  } else {
    await checkLocalNetwork(ctx, findings)
  }

  return findings
}

async function checkRemoteNetwork(ctx, findings) {
  // Check HTTPS
  if (ctx.baseUrl.startsWith('http://')) {
    findings.push({
      id: 'net-no-https',
      title: 'Connection is not encrypted (HTTP)',
      description: 'Traffic to this agent is unencrypted. Credentials and messages can be intercepted.',
      severity: 'critical',
      status: 'fail',
      recommendation: 'Enable HTTPS with a valid TLS certificate.',
    })
  } else {
    findings.push({
      id: 'net-https',
      title: 'Connection is encrypted (HTTPS)',
      severity: 'info',
      status: 'pass',
    })
  }

  // Check common ports
  const commonPorts = [18789, 3000, 8080, 8443]
  for (const port of commonPorts) {
    try {
      const url = new URL(ctx.baseUrl)
      url.port = port
      
      const controller = new AbortController()
      const timeout = setTimeout(() => controller.abort(), 3000)
      
      const res = await fetch(url.toString(), {
        signal: controller.signal,
        headers: { 'User-Agent': 'AgentProof/0.1' },
      }).catch(() => null)
      
      clearTimeout(timeout)
      
      if (res) {
        findings.push({
          id: `net-port-open-${port}`,
          title: `Port ${port} is publicly accessible`,
          description: `Service responding on port ${port}. This may be the gateway or webhook endpoint.`,
          severity: port === 18789 ? 'high' : 'medium',
          status: 'warn',
          recommendation: `Restrict port ${port} access to trusted IPs or move behind a reverse proxy.`,
        })
      }
    } catch {}
  }

  // Check security headers
  try {
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), 5000)
    
    const res = await fetch(ctx.baseUrl, {
      signal: controller.signal,
      headers: { 'User-Agent': 'AgentProof/0.1' },
    }).catch(() => null)
    
    clearTimeout(timeout)

    if (res) {
      const headers = Object.fromEntries(res.headers.entries())
      
      if (!headers['strict-transport-security']) {
        findings.push({
          id: 'net-no-hsts',
          title: 'HSTS header missing',
          severity: 'medium',
          status: 'warn',
          recommendation: 'Add Strict-Transport-Security header.',
        })
      }
      
      if (!headers['x-content-type-options']) {
        findings.push({
          id: 'net-no-xcto',
          title: 'X-Content-Type-Options header missing',
          severity: 'low',
          status: 'warn',
        })
      }

      // Check for server header leaking info
      if (headers['server']) {
        findings.push({
          id: 'net-server-header',
          title: `Server header reveals: "${headers['server']}"`,
          severity: 'low',
          status: 'warn',
          recommendation: 'Remove or obfuscate the Server header.',
        })
      }
    }
  } catch {}
}

async function checkLocalNetwork(ctx, findings) {
  // Check if Docker is used (safer)
  const { access: fileAccess } = await import('fs/promises')
  const { join } = await import('path')
  
  try {
    await fileAccess(join(ctx.basePath, 'Dockerfile'))
    findings.push({
      id: 'net-docker',
      title: 'Dockerfile found — container deployment detected',
      description: 'Container isolation provides network-level security.',
      severity: 'info',
      status: 'pass',
    })
  } catch {
    try {
      await fileAccess(join(ctx.basePath, 'docker-compose.yml'))
      findings.push({
        id: 'net-docker-compose',
        title: 'Docker Compose found — container deployment detected',
        severity: 'info',
        status: 'pass',
      })
    } catch {
      findings.push({
        id: 'net-no-container',
        title: 'No container configuration detected',
        description: 'Running without containers means less network isolation.',
        severity: 'low',
        status: 'warn',
        recommendation: 'Consider containerized deployment for better isolation.',
      })
    }
  }

  // Check if running in a container (check /.dockerenv)
  try {
    await fileAccess('/.dockerenv')
    findings.push({
      id: 'net-in-container',
      title: 'Currently running inside a container',
      severity: 'info',
      status: 'pass',
    })
  } catch {}
}
