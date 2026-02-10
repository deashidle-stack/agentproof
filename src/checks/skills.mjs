/**
 * Skill/Plugin Security Check
 * Analyzes installed skills and plugins for security concerns.
 */

import { readdir, readFile, access as fileAccess } from 'fs/promises'
import { join } from 'path'

export async function checkSkills(ctx) {
  const findings = []

  if (!ctx.isLocal) {
    findings.push({
      id: 'skills-remote-limited',
      title: 'Skill security check requires local access',
      severity: 'info',
      status: 'warn',
    })
    return findings
  }

  // Find skills directory
  const skillsDirs = ['skills', 'clawd/skills', '.openclaw/skills']
  let skillsPath = null

  for (const dir of skillsDirs) {
    try {
      await fileAccess(join(ctx.basePath, dir))
      skillsPath = join(ctx.basePath, dir)
      break
    } catch {}
  }

  if (!skillsPath) {
    findings.push({
      id: 'skills-no-dir',
      title: 'No skills directory found',
      severity: 'info',
      status: 'pass',
      description: 'No custom skills installed — smaller attack surface.',
    })
    return findings
  }

  // Count and list skills
  try {
    const entries = await readdir(skillsPath, { withFileTypes: true })
    const skillDirs = entries.filter(e => e.isDirectory())

    findings.push({
      id: 'skills-count',
      title: `${skillDirs.length} skills installed`,
      severity: skillDirs.length > 20 ? 'medium' : 'info',
      status: skillDirs.length > 20 ? 'warn' : 'pass',
      description: skillDirs.length > 20 
        ? 'Large number of skills increases attack surface. Review whether all are necessary.'
        : `Skills: ${skillDirs.map(d => d.name).join(', ')}`,
    })

    // Check each skill for security indicators
    for (const skillDir of skillDirs.slice(0, 30)) { // Limit to avoid excessive scanning
      const skillPath = join(skillsPath, skillDir.name)
      
      try {
        // Check for shell scripts
        const files = await readdir(skillPath, { recursive: true }).catch(() => [])
        const shellScripts = (Array.isArray(files) ? files : []).filter(f => 
          typeof f === 'string' && (f.endsWith('.sh') || f.endsWith('.bash'))
        )
        
        if (shellScripts.length > 0) {
          findings.push({
            id: `skills-shell-${skillDir.name}`,
            title: `Skill "${skillDir.name}" contains shell scripts: ${shellScripts.join(', ')}`,
            description: 'Shell scripts in skills can execute arbitrary commands.',
            severity: 'medium',
            status: 'warn',
            recommendation: `Review shell scripts in ${skillDir.name} for malicious commands.`,
          })
        }

        // Check SKILL.md for external URL references
        try {
          const skillMd = await readFile(join(skillPath, 'SKILL.md'), 'utf8')
          const urls = skillMd.match(/https?:\/\/[^\s)]+/g) || []
          const externalUrls = urls.filter(u => !u.includes('deveras.no') && !u.includes('github.com'))
          
          if (externalUrls.length > 3) {
            findings.push({
              id: `skills-external-urls-${skillDir.name}`,
              title: `Skill "${skillDir.name}" references ${externalUrls.length} external URLs`,
              severity: 'low',
              status: 'warn',
              description: 'Skills referencing many external URLs may fetch untrusted content.',
            })
          }
        } catch {}
      } catch {}
    }
  } catch (err) {
    findings.push({
      id: 'skills-read-error',
      title: `Could not read skills directory: ${err.message}`,
      severity: 'low',
      status: 'warn',
    })
  }

  return findings
}
