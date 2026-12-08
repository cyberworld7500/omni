const { spawn } = require('child_process');

/**
 * Recon Engine
 * SURVEY phase: Map the target infrastructure.
 */
class ReconEngine {
  constructor(logger) {
    this.logger = logger;
  }

  async nmapScan(host) {
    return new Promise((resolve) => {
      const target = host.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
      this.logger.info('[NMAP] Scanning ' + target);
      const proc = spawn('nmap', ['-Pn', '-sV', '-sC', '--top-ports', '1000', '--open', '-oX', '-', target], { timeout: 300000 });
      let out = '', err = '';
      proc.stdout.on('data', d => out += d.toString());
      proc.stderr.on('data', d => err += d.toString());
      proc.on('close', () => {
        const ports = [];
        const re = /<port protocol="([^"]+)" portid="(\d+)"><state state="open"[^>]*><service name="([^"]*)"[^>]*>/g;
        let m; while ((m = re.exec(out)) !== null) ports.push({ protocol: m[1], port: parseInt(m[2]), service: m[3] });
        resolve({ tool: 'nmap', target, ports, raw: out.slice(-15000) });
      });
      proc.on('error', e => resolve({ tool: 'nmap', target, ports: [], error: e.message }));
    });
  }

  async httpxProbe(url) {
    return new Promise((resolve) => {
      this.logger.info('[HTTPX] Probing ' + url);
      const proc = spawn('httpx', ['-u', url, '-silent', '-status-code', '-title', '-tech-detect', '-server', '-ip', '-csp-probe', '-timeout', '15'], { timeout: 60000 });
      let out = '';
      proc.stdout.on('data', d => out += d.toString());
      proc.on('close', () => resolve({ tool: 'httpx', url, result: out.trim(), technologies: this.parseHttpx(out) }));
      proc.on('error', e => resolve({ tool: 'httpx', url, error: e.message }));
    });
  }

  parseHttpx(output) {
    const techs = [];
    const m = output.match(/\[([^\]]+)\]/g);
    if (m) m.forEach(x => techs.push(x.replace(/[\[\]]/g, '')));
    return [...new Set(techs)];
  }

  async whatwebScan(url) {
    return new Promise((resolve) => {
      this.logger.info('[WHATWEB] Fingerprinting ' + url);
      const proc = spawn('whatweb', [url, '--log-json=/dev/stdout'], { timeout: 60000 });
      let out = '';
      proc.stdout.on('data', d => out += d.toString());
      proc.on('close', () => resolve({ tool: 'whatweb', url, fingerprint: out.slice(-5000) }));
      proc.on('error', e => resolve({ tool: 'whatweb', url, error: e.message }));
    });
  }

  async wafDetect(url) {
    const headers = {
      'User-Agent': 'PHANTOM-Scanner/5.0',
      'X-Scanner': 'test',
      'X-Payload': "' OR '1'='1"
    };
    try {
      const axios = require('axios');
      const resp = await axios.get(url, { headers, timeout: 15000, validateStatus: () => true });
      const body = (resp.data || '').toString().toLowerCase();
      const wafs = [];
      if (body.includes('cloudflare') || resp.headers['cf-ray']) wafs.push('Cloudflare');
      if (body.includes('incapsula') || resp.headers['x-iinfo']) wafs.push('Imperva/Incapsula');
      if (body.includes('sucuri') || resp.headers['x-sucuri-id']) wafs.push('Sucuri');
      if (body.includes('akamai') || resp.headers['x-akamai-transformed']) wafs.push('Akamai');
      if (body.includes('blocked') || body.includes('forbidden') || resp.status === 403) wafs.push('Generic WAF/IPS');
      return { wafs, status: resp.status, headers: resp.headers };
    } catch (e) {
      return { wafs: [], error: e.message };
    }
  }

  async fullSurvey(url) {
    const host = url.replace(/^https?:\/\//, '').split('/')[0];
    this.logger.info('[SURVEY] Full infrastructure survey of ' + url);
    const [nmap, httpx, whatweb, waf] = await Promise.allSettled([
      this.nmapScan(host),
      this.httpxProbe(url),
      this.whatwebScan(url),
      this.wafDetect(url)
    ]);
    return {
      url,
      nmap: nmap.status === 'fulfilled' ? nmap.value : { error: nmap.reason },
      httpx: httpx.status === 'fulfilled' ? httpx.value : { error: httpx.reason },
      whatweb: whatweb.status === 'fulfilled' ? whatweb.value : { error: whatweb.reason },
      waf: waf.status === 'fulfilled' ? waf.value : { error: waf.reason }
    };
  }
}

module.exports = ReconEngine;

