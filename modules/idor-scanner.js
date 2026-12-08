const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const axios = require('axios');

/**
 * IDOR Scanner - Insecure Direct Object Reference
 * Fuzzing paramètres API, IDs séquentiels, tokens access
 */
class IDORScanner {
  constructor(outputDir = './output/idor') {
    this.outputDir = outputDir;
    if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });
  }

  async scanEndpoints(endpointsFile, baseHeaders = {}, cookie = '') {
    const W = path.join(this.outputDir, 'idor_' + Date.now());
    fs.mkdirSync(W, { recursive: true });
    const findings = [];

    const endpoints = fs.readFileSync(endpointsFile, 'utf8').split('\n').map(l => l.trim()).filter(l => l && l.startsWith('http'));

    for (const ep of endpoints) {
      // Detect ID-like parameters
      const idParams = [];
      const parsed = new URL(ep);
      for (const [key, val] of parsed.searchParams) {
        if (/^\d+$/.test(val) || /^[a-f0-9]{8}-/.test(val) || /id|user|account|order|doc|file/i.test(key)) {
          idParams.push({ key, val, numeric: /^\d+$/.test(val) });
        }
      }

      // Also check path segments
      const pathParts = parsed.pathname.split('/');
      pathParts.forEach((part, idx) => {
        if (/^\d+$/.test(part) || /^[a-f0-9]{8}/.test(part)) {
          idParams.push({ pathIndex: idx, val: part, numeric: /^\d+$/.test(part) });
        }
      });

      // Sequential ID fuzzing for numeric IDs
      for (const param of idParams.filter(p => p.numeric)) {
        const baseVal = parseInt(param.val);
        const tests = [baseVal - 1, baseVal + 1, baseVal + 10, baseVal - 10, 1, 0, -1];
        for (const testVal of tests) {
          try {
            let testUrl;
            if (param.key) {
              const u = new URL(ep);
              u.searchParams.set(param.key, testVal);
              testUrl = u.toString();
            } else {
              const parts = parsed.pathname.split('/');
              parts[param.pathIndex] = testVal;
              testUrl = parsed.origin + parts.join('/') + parsed.search;
            }

            const res = await axios.get(testUrl, {
              headers: { ...baseHeaders, 'User-Agent': 'Mozilla/5.0' },
              timeout: 5000,
              validateStatus: () => true,
              maxRedirects: 0
            });

            if (res.status === 200 && res.data) {
              const snippet = typeof res.data === 'string' ? res.data.substring(0, 500) : JSON.stringify(res.data).substring(0, 500);
              // Check if we got different content than original
              const origRes = await axios.get(ep, { headers: baseHeaders, timeout: 3000, validateStatus: () => true });
              if (JSON.stringify(res.data) !== JSON.stringify(origRes.data)) {
                findings.push({
                  endpoint: ep, parameter: param.key || `path[${param.pathIndex}]`,
                  original: param.val, tested: testVal, status: res.status,
                  size: res.headers['content-length'] || Buffer.byteLength(JSON.stringify(res.data)),
                  vulnerability: 'IDOR', severity: 'high', evidence: snippet
                });
                break; // Stop testing this parameter
              }
            }
          } catch (e) {}
        }
      }
    }

    const rf = path.join(W, 'idor_findings.json');
    fs.writeFileSync(rf, JSON.stringify(findings, null, 2));
    return { findings, report: rf, count: findings.length };
  }

  async apiIDORScan(baseUrl, authToken = '') {
    // IDOR spécifique API REST
    const headers = authToken ? { 'Authorization': `Bearer ${authToken}`, 'Content-Type': 'application/json' } : {};
    const idPatterns = [
      '/api/users/{id}', '/api/orders/{id}', '/api/documents/{id}',
      '/api/admin/users/{id}', '/api/v1/accounts/{id}', '/api/customers/{id}'
    ];
    const findings = [];

    for (const pattern of idPatterns) {
      for (let testId = 1; testId <= 50; testId++) {
        try {
          const url = baseUrl + pattern.replace('{id}', testId);
          const res = await axios.get(url, { headers, timeout: 3000, validateStatus: () => true });
          if (res.status === 200 && res.data && (res.data.id || res.data.user || res.data.email)) {
            findings.push({ url, status: res.status, id: testId, data: res.data, severity: 'critical' });
          }
        } catch (e) {}
      }
    }
    return findings;
  }
}

module.exports = IDORScanner;
