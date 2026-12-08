const fs = require('fs');
const path = require('path');

class ReportModule {
  constructor(config) {
    this.outputDir = config.reporting && config.reporting.output_dir ? config.reporting.output_dir : './reports';
    if (!fs.existsSync(this.outputDir)) {
      fs.mkdirSync(this.outputDir, { recursive: true });
    }
  }

  generate(findings, scope) {
    const reportId = 'report_' + Date.now();
    const filePath = path.join(this.outputDir, reportId + '.json');
    const totalVulns = findings.reduce((acc, f) => acc + (f.vulnerabilities && f.vulnerabilities.length ? f.vulnerabilities.length : 0), 0);
    const critical = findings.reduce((acc, f) => acc + (f.vulnerabilities ? f.vulnerabilities.filter(v => v.severity === 'critical').length : 0), 0);
    const high = findings.reduce((acc, f) => acc + (f.vulnerabilities ? f.vulnerabilities.filter(v => v.severity === 'high').length : 0), 0);
    const report = {
      report_id: reportId,
      generated_at: new Date().toISOString(),
      engagement: scope.scope,
      summary: {
        total_targets: findings.length,
        total_vulnerabilities: totalVulns,
        critical: critical,
        high: high
      },
      findings: findings
    };
    fs.writeFileSync(filePath, JSON.stringify(report, null, 2));
    return { report_id: reportId, path: filePath, report: report };
  }

  generateMarkdown(findings, scope) {
    const reportId = 'report_' + Date.now();
    const filePath = path.join(this.outputDir, reportId + '.md');
    let md = '# Pentest Report\n\n';
    md += '**Engagement:** ' + scope.scope.engagement_id + '  \n';
    md += '**Client:** ' + (scope.scope.client || 'N/A') + '  \n';
    md += '**Date:** ' + new Date().toISOString() + '  \n\n';
    md += '## Findings\n\n';
    for (const f of findings) {
      md += '### ' + f.target + '\n\n';
      md += '```json\n' + JSON.stringify(f, null, 2) + '\n```\n\n';
    }
    fs.writeFileSync(filePath, md);
    return filePath;
  }
}

module.exports = ReportModule;

