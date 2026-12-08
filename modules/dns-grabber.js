const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

/**
 * DNS Grabber - Reconnaissance DNS chirurgicale
 */
class DNSGrabber {
  constructor(outputDir = './output/dns') {
    this.outputDir = outputDir;
    if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });
  }

  spawnCmd(cmd, timeoutMin = 5) {
    return new Promise((resolve) => {
      const proc = spawn(cmd, { shell: true, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '', err = '';
      const timer = setTimeout(() => { proc.kill('SIGKILL'); resolve({ stdout: out, stderr: err, killed: true }); }, timeoutMin * 60 * 1000);
      proc.stdout.on('data', d => out += d.toString());
      proc.stderr.on('data', d => err += d.toString());
      proc.on('close', code => { clearTimeout(timer); resolve({ stdout: out, stderr: err, code }); });
    });
  }

  async fullRecon(domain) {
    const W = path.join(this.outputDir, domain.replace(/[^a-zA-Z0-9.-]/g, '_'));
    fs.mkdirSync(W, { recursive: true });
    const results = {
      domain, records: {}, zoneTransfer: null, subdomains: [], bruteforce: [],
      reverseDNS: [], takeovers: [], timestamp: Date.now(), files: {}
    };

    // 1. Dig ANY
    const any = await this.spawnCmd(`dig ANY ${domain} +short`, 2);
    results.records.any = any.stdout.split('\n').filter(l => l.trim());

    // 2. NS records
    const ns = await this.spawnCmd(`dig NS ${domain} +short`, 2);
    results.records.ns = ns.stdout.split('\n').filter(l => l.trim());

    // 3. MX records
    const mx = await this.spawnCmd(`dig MX ${domain} +short`, 2);
    results.records.mx = mx.stdout.split('\n').filter(l => l.trim());

    // 4. A / AAAA / TXT / CNAME
    for (const t of ['A', 'AAAA', 'TXT', 'CNAME', 'SOA']) {
      const r = await this.spawnCmd(`dig ${t} ${domain} +short`, 2);
      results.records[t.toLowerCase()] = r.stdout.split('\n').filter(l => l.trim());
    }

    // 5. Zone Transfer attempt against all NS
    for (const nsrv of results.records.ns) {
      const zt = await this.spawnCmd(`dig axfr ${domain} @${nsrv}`, 3);
      if (zt.stdout.includes(domain) && zt.stdout.split('\n').length > 10) {
        results.zoneTransfer = { server: nsrv, data: zt.stdout, vulnerable: true };
        const zf = path.join(W, 'zonetransfer.txt');
        fs.writeFileSync(zf, zt.stdout);
        results.files.zoneTransfer = zf;
      }
    }

    // 6. MassDNS bruteforce rapid (si all_subs dispo)
    const wordlist = '/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt';
    if (fs.existsSync(wordlist)) {
      const bf = await this.spawnCmd(`massdns -r /home/mass/pentest/resolvers.txt -t A -o S ${wordlist} -w ${W}/brute.out 2>/dev/null || true`, 10);
      if (fs.existsSync(`${W}/brute.out`)) {
        results.bruteforce = fs.readFileSync(`${W}/brute.out`, 'utf8').split('\n').filter(l => l.trim());
        results.files.bruteforce = `${W}/brute.out`;
      }
    }

    // 7. DNS takeover check (CNAME vers services cloud non provisionnés)
    const takeovers = [];
    for (const cname of results.records.cname || []) {
      const chk = await this.spawnCmd(`host ${cname} 2>/dev/null | grep -E "NXDOMAIN|not found"`, 2);
      if (chk.stdout.trim()) takeovers.push(cname);
    }
    results.takeovers = takeovers;

    // 8. Reverse DNS on A records
    for (const ip of results.records.a || []) {
      const rdns = await this.spawnCmd(`dig -x ${ip} +short 2>/dev/null`, 2);
      if (rdns.stdout.trim()) results.reverseDNS.push({ ip, hostname: rdns.stdout.trim() });
    }

    // Save report
    const rf = path.join(W, 'dns_recon.json');
    fs.writeFileSync(rf, JSON.stringify(results, null, 2));
    results.files.report = rf;

    return results;
  }

  async massDNS(domainsFile, outputFile) {
    // MassDNS massif multi-domaines
    const cmd = `massdns -r /home/mass/pentest/resolvers.txt -t A -o S -w ${outputFile} ${domainsFile}`;
    await this.spawnCmd(cmd, 15);
    if (fs.existsSync(outputFile)) {
      return fs.readFileSync(outputFile, 'utf8').split('\n').filter(l => l.trim()).map(l => {
        const parts = l.split(' ');
        return { domain: parts[0] || '', type: parts[1] || '', answer: parts[2] || '' };
      });
    }
    return [];
  }
}

module.exports = DNSGrabber;
