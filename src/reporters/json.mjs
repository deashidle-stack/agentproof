/**
 * JSON Reporter
 * Outputs structured JSON for CI/CD integration, piping, and programmatic use.
 */

/**
 * Format results as a CI-friendly JSON object.
 * Includes exit-code guidance and GitHub Actions compatible output.
 */
export function formatJson(results, options = {}) {
  const { compact = false, ciMode = false } = options

  const output = compact
    ? {
        score: results.score,
        grade: results.grade,
        pass: results.score >= 70,
        critical: results.summary.critical,
        high: results.summary.high,
        total: results.summary.total,
      }
    : results

  if (ciMode) {
    // GitHub Actions compatible output
    const lines = []
    
    // Set output variables
    lines.push(`::set-output name=score::${results.score}`)
    lines.push(`::set-output name=grade::${results.grade}`)
    lines.push(`::set-output name=pass::${results.score >= 70}`)
    
    // Annotations for findings
    for (const f of results.findings.filter(f => f.status === 'fail')) {
      const level = f.severity === 'critical' ? 'error' : 'warning'
      const file = f.file || ''
      lines.push(`::${level} ${file ? `file=${file}` : ''}::${f.title}`)
    }
    
    return lines.join('\n')
  }

  return JSON.stringify(output, null, compact ? 0 : 2)
}
