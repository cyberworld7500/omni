#!/usr/bin/env node
/**
 * L0p4Map Module — Port Node.js du scanner reseau L0p4Map
 * Decouverte ARP + nmap, OUI lookup, fingerprint TTL/OS, roles, topologie,
 * attack surface nmap -sV -sC, tri automatique par risque.
 */
'use strict';

const { exec, execSync, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const net = require('net');
const dns = require('dns').promises;

const COMMON_PORTS = [22, 23, 25, 53, 80, 110, 135, 139, 143, 161, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017];

const PORT_RISK = {
  21: 2, 22: 1, 23: 3, 25: 1, 53: 1, 80: 1, 110: 1, 111: 2, 135: 2, 137: 2, 138: 2, 139: 3, 143: 1,
  161: 2, 389: 2, 443: 1, 445: 3, 512: 2, 513: 2, 514: 2, 873: 2, 1080: 2, 1433: 3, 1521: 3, 2049: 2,
  2375: 3, 2376: 3, 3000: 1, 3306: 3, 3389: 3, 4369: 2, 5432: 3, 5601: 1, 5900: 3, 5901: 3, 5984: 2,
  5985: 3, 5986: 3, 6379: 3, 7001: 2, 8000: 1, 8080: 1, 8081: 1, 8161: 2, 8443: 1, 8888: 1, 9000: 1,
  9042: 2, 9092: 2, 9200: 3, 9300: 2, 10000: 1, 11211: 3, 11214: 2, 27017: 3, 27018: 2, 50000: 2, 50070: 2
};

const ROUTER_VENDORS = ['cisco', 'mikrotik', 'ubiquiti', 'juniper', 'fortinet', 'edgecore', 'brocade', 'h3c', 'huawei', 'dell', 'avaya', 'nortel', 'zte'];
const AP_VENDORS = ['tp-link', 'netgear', 'dlink', 'linksys', 'tenda', 'zyxel', 'aruba', 'ruckus', 'meraki', 'cambium', 'aerohive', 'ubiquiti'];
const ROUTER_HOSTNAMES = ['router', 'gw', 'gateway', 'firewall', 'pfsense', 'opnsense', 'vyos', 'mikrotik', 'cisco', 'switch', 'ap-', 'accesspoint', 'wifi', 'hotspot'];
const SWITCH_KEYWORDS = ['switch', 'edgecore', 'brocade', 'cumulus', 'dell', 'juniper', 'extreme', 'alcatel', 'mikrotik'];
const RPI_VENDORS = ['raspberry', 'element14', 'raspberry pi'];
const VM_KEYWORDS = ['vmware', 'virtualbox', 'parallels', 'qemu', 'microsoft corporation', 'intel corporate'];

function runSync(cmd, timeout = 8000) {
  try { return execSync(cmd, { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'ignore'] }); }
  catch (e) { return e.stdout || ''; }
}

class L0p4MapModule {
  constructor(opts = {}) {
    this.ouiPath = opts.ouiPath || path.join(__dirname, '..', 'data', 'oui.csv');
    this.nmap = opts.nmap || '/usr/bin/nmap';
    this.tracerouteBin = opts.tracerouteBin || '/usr/bin/traceroute';
    this._oui = null;
    this.discoveryHistory = [];
    this.state = { running: false, subnet: null, startTime: null, progress: 0, hosts: [], phase: 'idle' };
    this._abortFlag = false;
    this._child = null;
  }

  _loadOui() {
    if (this._oui) return this._oui;
    this._oui = new Map();
    try {
      const data = fs.readFileSync(this.ouiPath, 'utf8');
      for (const line of data.split('\n')) {
        if (!line || line.startsWith('Registry')) continue;
        const parts = line.split(',');
        if (parts.length >= 3 && /^[0-9A-Fa-f]{6}$/.test(parts[1] || '')) {
          const oui = parts[1].trim().toUpperCase();
          let name = parts.slice(2).join(',').trim().replace(/^"|"$/g, '').trim();
          if (name) this._oui.set(oui, name);
        }
      }
    } catch (e) {}
    return this._oui;
  }

  getVendor(mac) {
    if (!mac) return '';
    const clean = String(mac).toUpperCase().replace(/[^0-9A-F]/g, '');
    if (clean.length < 6) return '';
    return this._loadOui().get(clean.slice(0, 6)) || '';
  }

  getInterfaces() {
    const out = runSync("ip -o -4 addr show 2>/dev/null", 5000);
    const routeOut = runSync("ip route show default 2>/dev/null", 5000);
    let gw = null;
    const mGw = routeOut.match(/default via (\d+\.\d+\.\d+\.\d+)/);
    if (mGw) gw = mGw[1];
    const interfaces = [];
    for (const line of out.split('\n')) {
      const m = line.match(/^\d+:\s+(\S+?)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)\/(\d+)/);
      if (!m) continue;
      const name = m[1], ip = m[2], prefix = parseInt(m[3], 10);
      if (name === 'lo' || ip.startsWith('127.')) continue;
      interfaces.push({ name, ip, prefix, netmask: prefixToMask(prefix), subnet: ipToSubnet(ip, prefix), gateway: gw, isDefault: gw ? isIpInSubnet(gw, ipToSubnet(ip, prefix)) : false });
    }
    return interfaces;
  }

  getLocalSubnet(ifaceName) {
    const ifs = this.getInterfaces();
    if (ifaceName) { const f = ifs.find(i => i.name === ifaceName); return f ? f.subnet : null; }
    const def = ifs.find(i => i.isDefault) || ifs[0];
    return def ? def.subnet : null;
  }

  async _dnsHostname(ip) {
    try {
      const hostnames = await dns.reverse(ip);
      if (hostnames && hostnames.length) return hostnames[0];
    } catch {}
    try {
      const out = runSync(`getent hosts ${ip} 2>/dev/null | head -1`, 3000);
      const parts = out.trim().split(/\s+/);
      if (parts.length >= 2 && parts[1] !== ip) return parts[1];
    } catch {}
    return null;
  }

  async _mdnsHostname(ip) {
    try {
      const out = runSync(`avahi-resolve -a ${ip} 2>/dev/null | head -1`, 3000);
      const parts = out.trim().split(/\s+/);
      if (parts.length >= 2 && parts[1] && parts[1].endsWith('.local')) return parts[1];
    } catch {}
    return null;
  }

  async resolveHostname(ip) {
    const d = await this._dnsHostname(ip);
    if (d && d !== ip) return d;
    const m = await this._mdnsHostname(ip);
    if (m) return m;
    return d;
  }

  async _probeTTL(ip) {
    return new Promise((resolve) => {
      exec(`ping -c 1 -W 1 ${ip} 2>/dev/null`, { timeout: 4000 }, (err, stdout) => {
        const m = stdout.match(/ttl=(\d+)/i);
        resolve(m ? parseInt(m[1], 10) : null);
      });
    });
  }

  ttlToOsHint(ttl) {
    if (ttl === null || ttl === undefined) return 'unknown';
    if (ttl <= 64) return 'linux/macos';
    if (ttl <= 128) return 'windows';
    return 'network_device';
  }

  async _probePorts(ip, ports, timeout = 500, concurrency = 24) {
    const results = [];
    let idx = 0;
    async function worker() {
      while (idx < ports.length) {
        const port = ports[idx++];
        const open = await new Promise((res) => {
          const s = new net.Socket();
          s.setTimeout(timeout);
          let done = false;
          const finish = (v) => { if (!done) { done = true; s.destroy(); res(v); } };
          s.on('connect', () => finish(true));
          s.on('timeout', () => finish(false));
          s.on('error', () => finish(false));
          s.connect(port, ip);
        });
        if (open) results.push(port);
      }
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, ports.length) }, worker));
    return results.sort((a, b) => a - b);
  }

  inferRole(host, gatewayIp) {
    const ip = host.ip || '';
    const vendor = (host.vendor || '').toLowerCase();
    const hostname = (host.hostname || '').toLowerCase();
    const openPorts = host.open_ports || [];
    const ttl = host.ttl;
    const isGateway = ip === gatewayIp;

    if (isGateway) return 'gateway';
    if (['router', 'gateway', '_gateway', 'default-gateway'].includes(hostname)) return 'gateway';
    if (ROUTER_VENDORS.some(k => vendor.includes(k))) return 'router';
    if (AP_VENDORS.some(k => vendor.includes(k))) return 'ap';
    if (SWITCH_KEYWORDS.some(k => vendor.includes(k) || hostname.includes(k))) return 'switch';
    if (ROUTER_HOSTNAMES.some(k => hostname.includes(k))) return 'router';
    if (ttl !== null && ttl !== undefined && ttl > 128) return 'network_device';
    if (RPI_VENDORS.some(k => vendor.includes(k))) return 'raspberry_pi';
    if (VM_KEYWORDS.some(k => vendor.includes(k))) return 'vm';
    if (vendor.includes('apple')) return 'apple';
    if (vendor.includes('samsung') || vendor.includes('huawei') || vendor.includes('xiaomi') || vendor.includes('oneplus') || vendor.includes('lg electronics')) return 'mobile';
    if (openPorts.includes(3389) || (openPorts.includes(139) && openPorts.includes(445))) return 'pc';
    if (openPorts.includes(22) && openPorts.includes(3306)) return 'server';
    if (openPorts.includes(80) || openPorts.includes(443)) return 'server';
    return 'unknown';
  }

  riskScore(host) {
    let score = 0;
    const ports = host.open_ports || [];
    const portDetails = host.ports || [];
    for (const p of ports) score += PORT_RISK[p] || 1;
    for (const pd of portDetails) {
      const p = parseInt(pd.port, 10);
      score += PORT_RISK[p] || 1;
      if (pd.vulns && pd.vulns.length) score += pd.vulns.length * 5;
    }
    if (host.vulns && host.vulns.length) score += host.vulns.length * 6;
    if (host.role === 'gateway') score += 2;
    if (host.role === 'router') score += 3;
    if (host.role === 'server') score += 2;
    if (host.os_hint === 'windows') score += 1;
    const sev = score >= 15 ? 'critical' : score >= 9 ? 'high' : score >= 5 ? 'medium' : score >= 2 ? 'low' : 'info';
    return { score, severity: sev };
  }

  async discover(subnet, opts = {}) {
    const onProgress = opts.onProgress || (() => {});
    const start = Date.now();
    this.state = { running: true, subnet, startTime: start, progress: 0, hosts: [], phase: 'discovery' };
    this._abortFlag = false;
    const hosts = new Map();

    onProgress({ phase: 'discovery', message: `Decouverte des hotes sur ${subnet} (nmap -sn + table ARP)...`, progress: 5 });

    try {
      const arp = fs.readFileSync('/proc/net/arp', 'utf8');
      for (const line of arp.split('\n').slice(1)) {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 4 && parts[0] && parts[2] === '0x2' && parts[3] !== '00:00:00:00:00:00') {
          const ip = parts[0], mac = parts[3];
          if (isIpInSubnet(ip, subnet) && !hosts.has(ip)) {
            hosts.set(ip, { ip, mac, vendor: this.getVendor(mac), source: 'arp' });
          }
        }
      }
    } catch {}

    await new Promise((resolve) => {
      const proc = spawn(this.nmap, ['-sn', '-n', subnet], { timeout: 180000 });
      this._child = proc;
      let out = '';
      proc.stdout.on('data', d => out += d.toString());
      proc.stderr.on('data', d => out += d.toString());
      proc.on('close', () => {
        let curIp = null;
        for (const line of out.split('\n')) {
          const mHost = line.match(/Nmap scan report for ([\d.]+)/);
          if (mHost) { curIp = mHost[1]; if (!hosts.has(curIp)) hosts.set(curIp, { ip: curIp, mac: null, vendor: '', source: 'nmap' }); continue; }
          const mMac = line.match(/MAC Address:\s*([0-9A-Fa-f:]{17})\s*\(([^)]+)\)/);
          if (mMac && curIp) {
            const h = hosts.get(curIp);
            if (h) { h.mac = mMac[1].toUpperCase(); h.vendor = mMac[2].trim(); }
          }
        }
        this._child = null;
        resolve();
      });
    });

    const hostList = [...hosts.values()];
    onProgress({ phase: 'fingerprint', message: `${hostList.length} hotes decouverts — fingerprinting (TTL, hostname, ports)...`, progress: 30 });

    let done = 0;
    const total = hostList.length;
    for (const host of hostList) {
      if (this._abortFlag) break;
      const [ttl, hostname, openPorts] = await Promise.all([
        this._probeTTL(host.ip),
        this.resolveHostname(host.ip),
        opts.probePorts === false ? Promise.resolve([]) : this._probePorts(host.ip, opts.ports || COMMON_PORTS)
      ]);
      host.ttl = ttl;
      host.os_hint = this.ttlToOsHint(ttl);
      host.hostname = hostname;
      host.open_ports = openPorts;
      host.ports = openPorts.map(p => ({ port: p, protocol: 'tcp', state: 'open', service: guessService(p) }));
      done++;
      if (done % 8 === 0 || done === total) {
        onProgress({ phase: 'fingerprint', message: `Fingerprint ${done}/${total}...`, progress: 30 + Math.round((done / Math.max(total, 1)) * 50) });
      }
    }

    if (this._abortFlag) {
      this.state.running = false;
      this.state.phase = 'aborted';
      this.state.hosts = hostList;
      onProgress({ phase: 'aborted', message: 'Scan interrompu : ' + hostList.length + ' hotes traites', progress: 100 });
      return { id: 'l0p4_abort_' + Date.now(), timestamp: new Date().toISOString(), subnet, hosts: hostList, aborted: true };
    }

    const gwIp = this.getInterfaces().find(i => i.isDefault)?.gateway || null;
    for (const host of hostList) {
      host.role = this.inferRole(host, gwIp);
      host.gateway = gwIp;
      const risk = this.riskScore(host);
      host.risk_score = risk.score;
      host.risk_severity = risk.severity;
    }

    hostList.sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));

    this.state.running = false;
    this.state.phase = 'done';
    this.state.progress = 100;
    this.state.hosts = hostList;
    this.state.elapsed = Date.now() - start;
    const record = { id: 'l0p4_' + Date.now(), timestamp: new Date().toISOString(), subnet, hosts: hostList, elapsed: this.state.elapsed, gateway: gwIp };
    this.discoveryHistory.unshift(record);
    if (this.discoveryHistory.length > 20) this.discoveryHistory.pop();
    onProgress({ phase: 'done', message: `Termine : ${hostList.length} hotes en ${(this.state.elapsed / 1000).toFixed(1)}s`, progress: 100 });
    return record;
  }

  async traceroute(ip) {
    return new Promise((resolve) => {
      try {
        const out = runSync(`${this.tracerouteBin} -n -w 1 -m 15 -q 1 ${ip} 2>/dev/null`, 30000);
        const hops = [];
        for (const line of out.split('\n')) {
          const m = line.match(/^\s*(\d+)\s+([\d.*]+)/);
          if (m) hops.push({ hop: parseInt(m[1], 10), ip: m[2] });
        }
        resolve({ ok: true, target: ip, hops, raw: out.slice(-4000) });
      } catch (e) {
        resolve({ ok: false, target: ip, error: e.message });
      }
    });
  }

  buildTopology(hosts, gatewayIp) {
    const gw = gatewayIp || hosts.find(h => h.role === 'gateway')?.ip || null;
    const nodes = hosts.map(h => ({ ...h }));
    const edges = [];
    const tier1 = nodes.filter(h => ['router', 'ap', 'switch', 'network_device'].includes(h.role) && h.ip !== gw);
    const tier2 = nodes.filter(h => h.ip !== gw && !tier1.includes(h));
    let gwNode = nodes.find(h => h.ip === gw);
    if (!gwNode && gw) { gwNode = { ip: gw, mac: null, vendor: '', hostname: 'gateway', role: 'gateway' }; nodes.unshift(gwNode); }
    if (gwNode) {
      for (const t of tier1) edges.push({ source: gw, target: t.ip });
      if (tier1.length === 0) {
        for (const t of tier2) edges.push({ source: gw, target: t.ip });
      } else {
        tier2.forEach((t, i) => { edges.push({ source: tier1[i % tier1.length].ip, target: t.ip }); });
      }
    }
    return { gateway: gw, nodes, edges, tier1: tier1.map(h => h.ip), tier2: tier2.map(h => h.ip) };
  }

  async attackSurface(ip, opts = {}) {
    const ports = opts.ports || '1-1000';
    const outFile = path.join(opts.outputDir || path.join(__dirname, '..', 'output'), `l0p4_${ip.replace(/\./g, '_')}_${Date.now()}`);
    const args = [this.nmap, '-sV', '-sC'];
    if (process.getuid && process.getuid() === 0) args.push('-O');
    args.push('-p', String(ports), '--open', '-oX', outFile + '.xml', '-oN', outFile + '.txt', ip);
    const exitCode = await new Promise((resolve) => {
      const proc = spawn(args[0], args.slice(1), { timeout: 1200000 });
      proc.on('close', (code) => resolve(code));
      proc.on('error', (err) => resolve('ERR:' + err.message));
    });
    const parsed = this.parseNmapXml(outFile + '.xml');
    if (exitCode !== 0 && (!parsed.hosts || parsed.hosts.length === 0)) {
      return { ok: false, ip, outFile, exitCode, hosts: [], error: parsed.error || ('nmap exit=' + exitCode), raw: fs.existsSync(outFile + '.txt') ? fs.readFileSync(outFile + '.txt', 'utf8').slice(-30000) : '' };
    }
    if (parsed.hosts && parsed.hosts.length && opts.msfIndex) {
      for (const host of parsed.hosts) {
        for (const port of host.ports || []) {
          if (port.service && port.version) {
            const match = opts.msfIndex.matchService(port.service, port.version);
            if (match && match.modules && match.modules.length) {
              port.vulns = match.modules.slice(0, 10).map(m => ({
                cve: m.cves && m.cves.length ? m.cves[0] : null,
                module: m.fullname,
                name: m.name,
                rank: m.rank,
                score: m.score
              }));
            }
          }
        }
      }
    }
    const risk = this.riskScore({ open_ports: [], ports: parsed.hosts?.[0]?.ports || [], vulns: [] });
    return { ok: true, ip, outFile, exitCode, ...parsed, riskScore: risk.score, severity: risk.severity, raw: fs.existsSync(outFile + '.txt') ? fs.readFileSync(outFile + '.txt', 'utf8').slice(-30000) : '' };
  }

  parseNmapXml(xmlPath) {
    try {
      const xml = fs.readFileSync(xmlPath, 'utf8');
      const hosts = [];
      const hostBlocks = xml.split('<host ').slice(1);
      for (const block of hostBlocks) {
        const mAddr = block.match(/<address addr="([\d.]+)" addrtype="ipv4"\/>/);
        const mMac = block.match(/<address addr="([0-9A-Fa-f:]{17})" addrtype="mac"\/>/);
        const mHost = block.match(/<hostname name="([^"]+)"/);
        const mOs = block.match(/<osmatch name="([^"]+)"/);
        const mTtl = block.match(/<ttl>(\d+)<\/ttl>/);
        const mStatus = block.match(/<status state="(\w+)"/);
        if (!mAddr) continue;
        const host = {
          ip: mAddr[1],
          mac: mMac ? mMac[1] : null,
          vendor: mMac ? this.getVendor(mMac[1]) || (block.match(/vendor="([^"]+)"/) || [])[1] || '' : '',
          hostname: mHost ? mHost[1] : '',
          os: mOs ? mOs[1] : '',
          ttl: mTtl ? parseInt(mTtl[1], 10) : null,
          status: mStatus ? mStatus[1] : 'up',
          ports: []
        };
        const portBlocks = block.split('<port ').slice(1);
        for (const pb of portBlocks) {
          const mPort = pb.match(/protocol="(\w+)" portid="(\d+)"/);
          const mState = pb.match(/<state state="(\w+)"/);
          const mService = pb.match(/<service name="([^"]+)"(?: product="([^"]*)")?(?: version="([^"]*)")?(?: extrainfo="([^"]*)")?/);
          const mScript = pb.match(/<script id="vulners" output="([^"]+)"/);
          if (!mPort || !mState) continue;
          const port = {
            port: mPort[2], protocol: mPort[1], state: mState[1],
            service: mService ? mService[1] : '',
            product: mService ? mService[2] || '' : '',
            version: mService ? mService[3] || '' : '',
            extrainfo: mService ? mService[4] || '' : '',
            vulners: mScript ? decodeXmlEntities(mScript[1]) : '',
            vulns: []
          };
          if (port.state === 'open') host.ports.push(port);
        }
        host.open_ports = host.ports.map(p => parseInt(p.port, 10));
        host.risk = this.riskScore(host);
        hosts.push(host);
      }
      hosts.sort((a, b) => (b.risk?.score || 0) - (a.risk?.score || 0));
      for (const h of hosts) h.ports.sort((a, b) => (PORT_RISK[parseInt(b.port, 10)] || 0) - (PORT_RISK[parseInt(a.port, 10)] || 0));
      return { hosts };
    } catch (e) {
      return { hosts: [], error: e.message };
    }
  }

  getState() {
    return { ...this.state, history: this.discoveryHistory.slice(0, 10) };
  }

  stop() {
    this._abortFlag = true;
    if (this._child) {
      try { this._child.kill('SIGKILL'); } catch (e) {}
      this._child = null;
    }
    return { ok: true, aborted: true };
  }
}

function prefixToMask(prefix) {
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return [(mask >>> 24) & 255, (mask >>> 16) & 255, (mask >>> 8) & 255, mask & 255].join('.');
}

function ipToLong(ip) {
  return ip.split('.').reduce((acc, o) => (acc << 8) + parseInt(o, 10), 0) >>> 0;
}

function ipToSubnet(ip, prefix) {
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  const net = (ipToLong(ip) & mask) >>> 0;
  return `${[(net >>> 24) & 255, (net >>> 16) & 255, (net >>> 8) & 255, net & 255].join('.')}/${prefix}`;
}

function isIpInSubnet(ip, subnet) {
  if (!subnet || !subnet.includes('/')) return false;
  const [netIp, prefixStr] = subnet.split('/');
  const prefix = parseInt(prefixStr, 10);
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return ((ipToLong(ip) & mask) >>> 0) === ((ipToLong(netIp) & mask) >>> 0);
}

function guessService(port) {
  const map = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 80: 'http', 110: 'pop3',
    111: 'rpcbind', 135: 'msrpc', 139: 'netbios-ssn', 143: 'imap', 161: 'snmp', 389: 'ldap',
    443: 'https', 445: 'microsoft-ds', 993: 'imaps', 995: 'pop3s', 1433: 'ms-sql-s',
    1521: 'oracle', 2049: 'nfs', 3306: 'mysql', 3389: 'ms-wbt-server', 5432: 'postgresql',
    5900: 'vnc', 6379: 'redis', 8080: 'http-proxy', 8443: 'https-alt', 9200: 'elasticsearch',
    11211: 'memcached', 27017: 'mongod'
  };
  return map[port] || 'unknown';
}

function decodeXmlEntities(s) {
  return String(s || '').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

module.exports = L0p4MapModule;
