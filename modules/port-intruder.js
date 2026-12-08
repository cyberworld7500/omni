const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const net = require('net');

const COMMON_SERVICES = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
  111: 'RPC', 135: 'MSRPC', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP', 389: 'LDAP',
  443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 514: 'Syslog', 587: 'SMTP-Submission',
  636: 'LDAPS', 873: 'Rsync', 993: 'IMAPS', 995: 'POP3S', 1080: 'SOCKS', 1433: 'MSSQL',
  1521: 'Oracle', 2049: 'NFS', 2375: 'Docker', 3000: 'HTTP-Alt', 3306: 'MySQL',
  3389: 'RDP', 5000: 'UPnP/HTTP', 5432: 'PostgreSQL', 5900: 'VNC', 5985: 'WinRM',
  6379: 'Redis', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt', 8888: 'HTTP-Alt', 9200: 'Elasticsearch',
  11211: 'Memcached', 27017: 'MongoDB', 50000: 'SAP', 50070: 'HDFS'
};

/** Port listes de scan usuelles */
const PORT_RANGES = {
  'top20': [21,22,23,25,53,80,110,135,139,143,443,445,993,1433,1521,3306,3389,5432,5900,8080],
  'top100': [21,22,23,25,53,80,110,111,135,139,143,161,162,179,389,443,445,465,514,515,
    548,587,636,873,993,995,1025,1080,1099,1433,1521,1723,2049,2181,2375,3000,3268,3306,
    3389,3690,5432,5672,5900,5984,5985,6000,6379,6443,7001,8080,8081,8088,8443,8888,9000,
    9092,9200,9300,11211,27017],
  'top1000': null, // plage complète déléguée aux outils externes
  'all-open': [1], // géré comme plage 1-65535
};

/**
 * Port Intruder Pro v3 - Masscan/Naabu/RustScan/nmap + scan connect pure-Node
 */
class PortIntruder {
  constructor(logger) {
    this.logger = logger;
    this.masscan = '/usr/local/bin/masscan';
    this.naabu = '/home/mass/go/bin/naabu';
    this.rustscan = '/usr/bin/rustscan';
    this.nmap = '/usr/bin/nmap';
  }

  /**
   * Scan TCP connect pure-Node (aucune dépendance, pas de root).
   * Déterministe et portable — repli quand masscan/naabu absent.
   * @param {string} target IP/hostname
   * @param {number[]|string} ports  liste de ports ou nom de plage ('top20'|'top100'|'all' = 1-1024)
   * @param {object} opts {timeout, concurrency}
   */
  async scanPortsPure(target, ports, opts = {}) {
    const timeout = opts.timeout || 1500;
    const concurrency = opts.concurrency || 100;
    const host = this.resolveTarget(target);

    let list;
    if (Array.isArray(ports)) list = ports;
    else if (typeof ports === 'string') {
      if (ports === 'top20') list = PORT_RANGES.top20;
      else if (ports === 'top100') list = PORT_RANGES.top100;
      else if (ports === 'all') { list = []; for (let p = 1; p <= 65535; p++) list.push(p); }
      else { // "1-1024" ou "80,443"
        list = [];
        for (const part of ports.split(',')) {
          part = part.trim();
          const m = part.match(/^(\d+)-(\d+)$/);
          if (m) for (let p = parseInt(m[1]); p <= Math.min(parseInt(m[2]), 65535); p++) list.push(p);
          else { const n = parseInt(part); if (n) list.push(n); }
        }
      }
    } else return { error: true, message: 'ports invalide' };

    list = [...new Set(list)].filter((p) => p >= 1 && p <= 65535);

    const open = [];
    let idx = 0;
    const worker = () => new Promise((resolve) => {
      const next = () => {
        if (idx >= list.length) return resolve();
        const port = list[idx++];
        const sock = new net.Socket();
        let done = false;
        const finish = (state) => {
          if (done) return; done = true;
          sock.destroy();
          if (state === 'open') open.push({ port, state: 'open', service: COMMON_SERVICES[port] || null, tool: 'pure-node' });
          next();
        };
        sock.setTimeout(timeout);
        sock.once('connect', () => finish('open'));
        sock.once('timeout', () => finish('closed'));
        sock.once('error', () => finish('closed'));
        sock.connect(port, host);
      };
      next();
    });

    const workers = Array.from({ length: Math.min(concurrency, 1024) }, () => worker());
    await Promise.all(workers);
    open.sort((a, b) => a.port - b.port);
    return { target: host, mode: 'pure-node', scanned: list.length, openCount: open.length, ports: open, services: open.filter((p) => p.service).map((p) => `${p.port}: ${p.service}`) };
  }

  /**
   * Banner grabbing — lit les premières données renvoyées par un service.
   */
  grabBanner(target, port, timeout = 4000) {
    return new Promise((resolve) => {
      const host = this.resolveTarget(target);
      const sock = new net.Socket();
      let data = '';
      let done = false;
      const finish = () => {
        if (done) return; done = true;
        sock.destroy();
        resolve({ port, open: data.length > 0 || true, banner: data.split('\n')[0].slice(0, 200) || null });
      };
      sock.setTimeout(timeout);
      sock.once('connect', () => { /* certains services envoient sans attendre */ });
      sock.on('data', (d) => { data += d.toString('utf8', 0, 2000); if (data.length > 500) finish(); });
      sock.once('timeout', finish);
      sock.once('error', () => { done = true; sock.destroy(); resolve({ port, open: false, banner: null }); });
      sock.once('close', () => finish());
      sock.connect(port, host);
    });
  }

  /**
   * Scan rapide sur plages usuelles + banner grabbing des ports ouverts.
   */
  async scanCommon(target, opts = {}) {
    const pure = await this.scanPortsPure(target, opts.ports || 'top100', opts);
    // banner grabbing sur les ports ouverts (max 15)
    const bannered = [];
    const toGrab = pure.ports.slice(0, opts.maxBanners || 15);
    for (const p of toGrab) {
      const b = await this.grabBanner(target, p.port, opts.bannerTimeout || 3000);
      if (b.banner) bannered.push(b);
    }
    return { ...pure, banners: bannered, detected: bannered.length };
  }

  async probeServices(target, fast = true) {
    const results = { target, ports: [], services: [], masscan: null, naabu: null, rustscan: null, nmap: null };
    const W = path.join('./output', 'ports_' + target.replace(/[^a-zA-Z0-9.-]/g, '_'));
    fs.mkdirSync(W, { recursive: true });

    // 1. Masscan ultra-fast top 1000 ports
    if (fs.existsSync(this.masscan)) {
      try {
        const mc = await this.spawn(`${this.masscan} -p1-10000 --max-rate 10000 ${this.resolveTarget(target)} -oJ ${W}/masscan.json 2>/dev/null`, 5);
        if (fs.existsSync(`${W}/masscan.json`)) {
          const data = fs.readFileSync(`${W}/masscan.json`, 'utf8');
          const parsed = data.split('\n').filter(l => l.trim()).map(l => {
            try { return JSON.parse(l); } catch { return null; }
          }).filter(Boolean);
          parsed.forEach(p => {
            if (p.ports) p.ports.forEach(pt => results.ports.push({ port: pt.port, proto: pt.proto || 'tcp', state: 'open', tool: 'masscan' }));
          });
          results.masscan = parsed;
        }
      } catch (e) {}
    }

    // 2. Naabu SYN stealth + host discovery
    if (fs.existsSync(this.naabu)) {
      try {
        const naabu = await this.spawn(`${this.naabu} -host ${target} -silent -json -o ${W}/naabu.json 2>/dev/null`, 10);
        if (fs.existsSync(`${W}/naabu.json`)) {
          const lines = fs.readFileSync(`${W}/naabu.json`, 'utf8').split('\n').filter(l => l.trim());
          lines.forEach(l => {
            try {
              const d = JSON.parse(l);
              if (d.port) {
                results.ports.push({ port: d.port, host: d.host || target, state: 'open', tool: 'naabu' });
              }
            } catch {}
          });
          results.naabu = lines.length;
        }
      } catch (e) {}
    }

    // 3. RustScan fast + nmap service detection
    if (fs.existsSync(this.rustscan)) {
      try {
        const rs = await this.spawn(`${this.rustscan} -a ${target} --ulimit 5000 -t 1500 -- -sV -sC -oN ${W}/rust_nmap.txt 2>/dev/null`, fast ? 8 : 30);
        if (fs.existsSync(`${W}/rust_nmap.txt`)) {
          const txt = fs.readFileSync(`${W}/rust_nmap.txt`, 'utf8');
          const svcMatches = txt.match(/(\d+)\/(tcp|udp)\s+open\s+(\S+)\s+(.+)/g);
          if (svcMatches) {
            svcMatches.forEach(m => {
              const parts = m.match(/(\d+)\/(tcp|udp)\s+open\s+(\S+)\s+(.+)/);
              if (parts) {
                results.ports.push({ port: parseInt(parts[1]), proto: parts[2], service: parts[3], version: parts[4], tool: 'rustscan+nmap' });
              }
            });
          }
          results.rustscan = txt.length;
        }
      } catch (e) {}
    }

    // 4. Nmap fallback targeted scan on discovered ports
    if (results.ports.length > 0 && results.ports.length < 50) {
      const portList = [...new Set(results.ports.map(p => p.port))].join(',');
      try {
        const nm = await this.spawn(`${this.nmap} -sC -sV -p${portList} ${target} -oN ${W}/nmap_targeted.txt 2>/dev/null`, 15);
        if (fs.existsSync(`${W}/nmap_targeted.txt`)) {
          results.nmap = fs.readFileSync(`${W}/nmap_targeted.txt`, 'utf8');
        }
      } catch (e) {}
    }

    // Deduplicate ports, prefer nmap service data
    const dedup = new Map();
    results.ports.forEach(p => {
      const key = `${p.port}/${p.proto || 'tcp'}`;
      if (!dedup.has(key) || p.service) dedup.set(key, p);
    });
    results.ports = Array.from(dedup.values());
    results.services = results.ports.filter(p => p.service).map(p => `${p.port}/${p.proto || 'tcp'}: ${p.service} ${p.version || ''}`);

    return results;
  }

  resolveTarget(target) {
    // strip protocol for masscan
    return target.replace(/^https?:\/\//, '').split('/')[0];
  }

  spawn(cmd, timeoutMin = 10) {
    return new Promise((resolve, reject) => {
      const proc = spawn(cmd, { shell: true, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '', err = '', killed = false;
      const timer = setTimeout(() => { killed = true; proc.kill('SIGKILL'); resolve({ stdout: out, stderr: err, killed: true }); }, timeoutMin * 60 * 1000);
      proc.stdout.on('data', d => out += d.toString());
      proc.stderr.on('data', d => err += d.toString());
      proc.on('close', () => { if (!killed) clearTimeout(timer); resolve({ stdout: out, stderr: err }); });
      proc.on('error', er => { clearTimeout(timer); reject(er); });
    });
  }
}

module.exports = PortIntruder;
