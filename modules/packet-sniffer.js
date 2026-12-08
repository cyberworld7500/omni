const { spawn, execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const net = require('net');
const dgram = require('dgram');
const http = require('http');

/**
 * Packet Sniffer Pro — Interception réseau hybride "Wireshark-like"
 *
 * Modes (détection automatique en 'auto') :
 *  - 'tshark'  : capture PCAP réelle avec extraction de champs (http/dns/tcp/udp/arp)
 *  - 'tcpdump' : capture PCAP brute + parsing basique des lignes
 *  - 'docker'  : fallback via conteneur privilégié nicolaka/netshoot (tshark/tcpdump)
 *                utilisé quand les binaires locaux manquent et que docker est dispo
 *  - 'node'    : fallback portable sans root — proxy d'interception HTTP + écoute DNS
 *
 * Permet le streaming temps réel (onEvent), les stats par protocole, les flux (sessions)
 * et l'export JSON/texte.
 */
const DOCKER_IMAGE = 'nicolaka/netshoot';

class PacketSniffer {
  constructor(opts = {}) {
    this.outputDir = (opts && opts.outputDir) || path.join(__dirname, '..', 'output', 'sniffer');
    if (!fs.existsSync(this.outputDir)) fs.mkdirSync(this.outputDir, { recursive: true });

    this._onEvent = null;
    this._state = { running: false, mode: null, iface: null, listenPort: null, startedAt: null, stoppedAt: null, error: null };
    this._stats = { total: 0, http: 0, dns: 0, tcp: 0, udp: 0, arp: 0, tls: 0, other: 0, topSrc: {}, topDst: {}, topHosts: {} };
    this._flows = new Map();
    this._live = [];
    this._maxLive = 500;

    this._procs = [];
    this._dnsSocket = null;
    this._proxyServer = null;
    this._captureFile = null;
    this._docker = this._dockerAvailable();
    // Probe docker asynchrone (demarrage reel d'un conteneur) — certains hotes
    // ont un daemon qui repond mais ne demarre jamais les conteneurs.
    this._dockerProbe = this._probeDocker();
  }

  _probeDocker() {
    return new Promise((resolve) => {
      if (!this._docker) return resolve(false);
      const name = 'omni-sniff-probe-' + Date.now();
      let p;
      try {
        p = spawn('docker', ['run', '--rm', '--name', name, '-v', `${this.outputDir}:/captures`, DOCKER_IMAGE, 'true'], { stdio: 'ignore' });
      } catch { return resolve(false); }
      const t = setTimeout(() => {
        try { p.kill('SIGKILL'); } catch { /* noop */ }
        try { execSync(`docker rm -f ${name} >/dev/null 2>&1`, { timeout: 5000 }); } catch { /* noop */ }
        resolve(false);
      }, 12000);
      p.once('exit', (code) => { clearTimeout(t); resolve(code === 0); });
      p.once('error', () => { clearTimeout(t); resolve(false); });
    });
  }

  onEvent(cb) { this._onEvent = cb; }
  getState() { return { ...this._state }; }

  // ── Capacités de capture disponibles ────────────────────────────────────
  getCapabilities() {
    const caps = {
      tshark: !!this._findBin(['tshark']),
      tcpdump: !!this._findBin(['tcpdump']),
      node: true,
      docker: this._docker,
      dockerImage: DOCKER_IMAGE,
      outputDir: this.outputDir
    };
    caps.best = caps.tshark ? 'tshark' : caps.tcpdump ? 'tcpdump' : (caps.docker ? 'docker' : 'node');
    return caps;
  }

  _dockerAvailable() {
    try {
      const r = execSync('docker ps', { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] });
      return true;
    } catch { return false; }
  }

  getStats() {
    const sorted = (obj, n) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, v]) => ({ key: k, count: v }));
    return {
      ...this._stats,
      topSrc: sorted(this._stats.topSrc, 10),
      topDst: sorted(this._stats.topDst, 10),
      topHosts: sorted(this._stats.topHosts, 10),
      flows: this._flows.size
    };
  }
  getFlows(limit = 200) {
    return Array.from(this._flows.values()).slice(-limit);
  }
  getLive(limit = 200) { return this._live.slice(-limit); }

  _findBin(names) {
    for (const n of names) {
      const paths = [`/usr/sbin/${n}`, `/usr/bin/${n}`, `/usr/local/bin/${n}`, `/snap/bin/${n}`];
      for (const p of paths) { if (fs.existsSync(p)) return p; }
      try { const r = execSync(`which ${n}`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); if (r) return r; } catch { /* noop */ }
    }
    return null;
  }

  // Construit la commande de capture : binaire local OU docker privilégié
  _captureCmd(bin, args, fileInOut) {
    if (this._docker && !this._findBin([bin])) {
      const name = `omni-sniff-${Date.now()}`;
      const mapped = args.map(a => (fileInOut && a.startsWith(this.outputDir)) ? a.replace(this.outputDir, '/captures') : a);
      return {
        bin: 'docker',
        args: ['run', '--rm', '--name', name, '--net=host', '--privileged', '-v', `${this.outputDir}:/captures`, DOCKER_IMAGE, bin, ...mapped],
        container: name
      };
    }
    return { bin: this._findBin([bin]) || bin, args, container: null };
  }

  /**
   * Démarre la capture. mode: 'auto' | 'tshark' | 'tcpdump' | 'node'
   */
  async startCapture(opts = {}) {
    this.stopCapture();
    const mode = opts.mode || 'auto';
    const iface = opts.iface || 'any';
    const duration = opts.duration || 60;

    this._state = { running: true, mode: null, iface, startedAt: Date.now(), stoppedAt: null, error: null };
    this._stats = { total: 0, http: 0, dns: 0, tcp: 0, udp: 0, arp: 0, tls: 0, other: 0, topSrc: {}, topDst: {}, topHosts: {} };
    this._flows = new Map();
    this._live = [];

    // Choisir le mode réellement utilisé
    let usedMode = mode;
    if (mode === 'auto') {
      const caps = this.getCapabilities();
      const dockerOk = caps.docker && (await this._dockerProbe);
      usedMode = caps.tshark ? 'tshark' : caps.tcpdump ? 'tcpdump' : dockerOk ? 'docker' : 'node';
    } else if (mode === 'docker') {
      if (!this._docker) return { ok: false, error: 'Docker unavailable' };
      if (!(await this._dockerProbe)) usedMode = 'node';
    } else if (mode === 'tshark') {
      if (!this._findBin(['tshark']) && !this._docker) return { ok: false, error: 'tshark unavailable (and no docker fallback)' };
    } else if (mode === 'tcpdump') {
      if (!this._findBin(['tcpdump']) && !this._docker) return { ok: false, error: 'tcpdump unavailable (and no docker fallback)' };
    }
    this._state.mode = usedMode;

    if (usedMode === 'tshark') return this._captureTShark(iface, duration, opts.filter || null);
    if (usedMode === 'tcpdump') return this._captureTcpdump(iface, duration, opts.filter || null);
    if (usedMode === 'docker') return this._captureDocker(iface, duration, opts.filter || null);
    return this._captureNode(opts);
  }

  // ── Mode tshark : extraction de champs structurés ────────────────────────
  _captureTShark(iface, duration, filter) {
    const file = path.join(this.outputDir, `capture_${Date.now()}.pcap`);
    this._captureFile = file;
    const fargs = ['-i', iface, '-w', file, '-a', `duration:${duration}`];
    if (filter) fargs.push('-f', filter);
    fargs.push(
      '-T', 'fields',
      '-e', 'frame.number', '-e', 'frame.time_epoch',
      '-e', 'ip.src', '-e', 'ip.dst',
      '-e', '_ws.col.Protocol',
      '-e', 'tcp.srcport', '-e', 'tcp.dstport',
      '-e', 'udp.srcport', '-e', 'udp.dstport',
      '-e', 'arp.src.proto_ipv4', '-e', 'arp.dst.proto_ipv4',
      '-e', 'http.request.method', '-e', 'http.host', '-e', 'http.request.uri',
      '-e', 'dns.qry.name',
      '-E', 'separator=|', '-E', 'occurrence=f'
    );
    const cmd = this._captureCmd('tshark', fargs, true);
    const proc = spawn(cmd.bin, cmd.args, { stdio: ['ignore', 'pipe', 'ignore'] });
    proc.omniContainer = cmd.container;
    this._procs.push(proc);
    proc.stdout.on('data', (d) => this._ingestBuffer(d, (fields) => {
      const f = fields;
      const proto = (f[4] || 'other').toLowerCase();
      const src = f[2] || '', dst = f[3] || '';
      const sport = f[5] || f[7], dport = f[6] || f[8];
      const isHttp = proto === 'http' || (f[11] || f[12] || f[13]);
      const isDns = proto === 'dns' || f[14];
      this._emit({
        type: 'packet', proto: isHttp ? 'http' : isDns ? 'dns' : proto,
        src, dst, sport, dport,
        http: f[11] || f[12] || f[13] ? { method: f[11], host: f[12], uri: f[13] } : null,
        dns: f[14] || null,
        ts: f[1] ? parseFloat(f[1]) * 1000 : Date.now()
      }, proto, src, dst, f[12]);
    }));
    proc.on('close', () => { if (this._state.running) this._finish(); });
    proc.on('error', (e) => { this._state.error = 'tshark: ' + e.message; this._finish(); });
    return { ok: true, mode: 'tshark', iface: this._state.iface, duration, file, docker: !!cmd.container };
  }

  // ── Mode tcpdump : parsing basique des lignes ────────────────────────────
  _captureTcpdump(iface, duration, filter) {
    const file = path.join(this.outputDir, `capture_${Date.now()}.pcap`);
    this._captureFile = file;
    const wargs = ['-i', iface, '-nn', '-w', file];
    const largs = ['-i', iface, '-nn', '-l'];
    if (filter) { wargs.push('-f', filter); largs.push('-f', filter); }

    // Écrivain PCAP (auto-stop par durée via timeout)
    const wcmd = this._captureCmd('timeout', [String(duration), 'tcpdump', ...wargs], true);
    const wproc = spawn(wcmd.bin, wcmd.args, { stdio: ['ignore', 'ignore', 'ignore'] });
    wproc.omniContainer = wcmd.container;
    this._procs.push(wproc);

    // Lecture live des lignes
    const lcmd = this._captureCmd('timeout', [String(duration), 'tcpdump', ...largs], false);
    const txt = spawn(lcmd.bin, lcmd.args, { stdio: ['ignore', 'pipe', 'ignore'] });
    txt.omniContainer = lcmd.container;
    this._procs.push(txt);
    txt.stdout.on('data', (d) => this._ingestBuffer(d, (fields) => {
      const line = fields.join(' ');
      const m = line.match(/([\d.]+)\.(\d+)\s+>\s+([\d.]+)\.(\d+)/);
      let proto = 'other';
      if (/: Flags/.test(line)) proto = 'tcp';
      else if (/UDP/.test(line)) proto = 'udp';
      else if (/ARP/.test(line)) proto = 'arp';
      else if (/\sICMP\s/.test(line)) proto = 'icmp';
      this._emit({ type: 'packet', proto, src: m && m[1], sport: m && m[2], dst: m && m[3], dport: m && m[4], raw: line, ts: Date.now() }, proto, m && m[1], m && m[3], null);
    }));
    txt.on('close', () => { if (this._state.running) this._finish(); });
    txt.on('error', (e) => { this._state.error = 'tcpdump: ' + e.message; this._finish(); });
    return { ok: true, mode: 'tcpdump', iface: this._state.iface, duration, file, docker: !!lcmd.container };
  }

  // ── Mode docker : capture via conteneur privilégié netshoot (tshark d'abord) ─
  _captureDocker(iface, duration, filter) {
    // Préfère tshark dans le conteneur (champs structurés), sinon tcpdump
    try {
      execSync(`docker image inspect ${DOCKER_IMAGE} >/dev/null 2>&1`, { timeout: 10000 });
      return this._captureTShark(iface, duration, filter);
    } catch {
      return this._captureTcpdump(iface, duration, filter);
    }
  }

  // ── Mode node : proxy HTTP + écoute DNS (sans root) ──────────────────────
  _captureNode(opts) {
    const listenPort = opts.listenPort || 8081;
    this._state.listenPort = listenPort;
    const upstream = opts.upstream || 'http://127.0.0.1:3000';

    // Écoute DNS (optionnelle, port libre si 53 indisponible sans root)
    try {
      const dns = dgram.createSocket('udp4');
      dns.on('message', (msg, rinfo) => {
        const qname = this._parseDNSQuery(msg);
        this._emit({ type: 'packet', proto: 'dns', src: rinfo.address, sport: rinfo.port, dst: 'dns', dns: qname, ts: Date.now() }, 'dns', rinfo.address, 'dns', null);
      });
      dns.bind(53, () => { /* ok */ });
      dns.on('error', () => { /* port 53 verrouillé sans root — mode HTTP seulement */ });
      this._dnsSocket = dns;
    } catch { /* ignore */ }

    // Proxy d'interception HTTP
    const server = http.createServer((req, res) => {
      const target = new URL(req.url, upstream);
      const preq = http.request({ hostname: target.hostname, port: target.port, path: target.pathname + target.search, method: req.method, headers: { ...req.headers, host: target.host }, timeout: 10000 }, (pres) => {
        let body = '';
        pres.on('data', (c) => { body += c; if (body.length > 8192) body = body.slice(0, 8192); });
        pres.on('end', () => {
          this._emit({ type: 'packet', proto: 'http', src: 'client', dst: target.host, http: { method: req.method, host: target.host, uri: target.pathname, status: pres.statusCode, ctype: pres.headers['content-type'] }, body: body.slice(0, 512), ts: Date.now() }, 'http', 'client', target.host, target.host);
          res.writeHead(pres.statusCode, pres.headers);
          res.end(body);
        });
      });
      preq.on('error', () => { res.writeHead(502); res.end('Bad gateway'); });
      preq.on('timeout', () => preq.destroy());
      if (req.method === 'POST' || req.method === 'PUT') req.pipe(preq); else preq.end();
    });
    // Ecoute avec retry automatique si le port est pris (EADDRINUSE)
    let boundPort = listenPort;
    const tryListen = (port, attemptsLeft) => {
      server.once('error', (e) => {
        if (e.code === 'EADDRINUSE' && attemptsLeft > 0) {
          tryListen(port + 1, attemptsLeft - 1);
        } else {
          this._state.error = 'proxy: ' + e.message;
          this._finish();
        }
      });
      server.listen(port, '0.0.0.0', () => { boundPort = port; this._state.listenPort = port; });
    };
    tryListen(listenPort, 20);
    this._proxyServer = server;

    return { ok: true, mode: 'node', iface: 'http-proxy', listenPort: boundPort, upstream, dnsListen: this._dnsSocket ? 53 : 'unavailable' };

  }

  _parseDNSQuery(msg) {
    try {
      let off = 12, name = '';
      while (off < msg.length) {
        const len = msg[off];
        if (len === 0) break;
        if (len >= 64) break;
        name += msg.slice(off + 1, off + 1 + len).toString() + '.';
        off += len + 1;
      }
      return name || null;
    } catch { return null; }
  }

  // Buffer d'entrée : découpage en lignes par \n
  _ingestBuffer(buf, handler) {
    const text = buf.toString();
    const lines = text.split('\n').filter((l) => l.trim().length > 0);
    for (const line of lines) {
      handler(line.split('|'));
    }
  }

  _emit(pkt, proto, src, dst, host) {
    this._state.filtered = (this._state.filtered || 0) + 1;
    this._stats.total++;
    if (this._stats[proto] !== undefined) this._stats[proto]++;
    else this._stats.other++;
    if (src) this._stats.topSrc[src] = (this._stats.topSrc[src] || 0) + 1;
    if (dst) this._stats.topDst[dst] = (this._stats.topDst[dst] || 0) + 1;
    if (host) this._stats.topHosts[host] = (this._stats.topHosts[host] || 0) + 1;

    // flux (session)
    const fkey = `${src || '?'}:${pkt.sport || '?'}<->${dst || '?'}:${pkt.dport || '?'}`;
    const prev = this._flows.get(fkey);
    this._flows.set(fkey, { src: src || '?', dst: dst || '?', sport: pkt.sport, dport: pkt.dport, proto, last: Date.now(), count: prev ? prev.count + 1 : 1 });

    this._live.push(pkt);
    if (this._live.length > this._maxLive) this._live.splice(0, this._live.length - this._maxLive);
    if (this._onEvent) this._onEvent(pkt);
  }

  _finish() {
    this._state.running = false;
    this._state.stoppedAt = Date.now();
  }

  stopCapture() {
    for (const p of this._procs) {
      try { p.kill('SIGKILL'); } catch { /* noop */ }
      if (p.omniContainer) {
        try { execSync(`docker kill ${p.omniContainer} >/dev/null 2>&1`, { timeout: 5000 }); } catch { /* noop */ }
      }
    }
    this._procs = [];
    if (this._dnsSocket) { try { this._dnsSocket.close(); } catch {} this._dnsSocket = null; }
    if (this._proxyServer) { try { this._proxyServer.close(); } catch {} this._proxyServer = null; }
    if (this._state.running) this._finish();
    return { ok: true, state: this._state };
  }

  exportCapture(format = 'json') {
    const data = { state: this._state, stats: this.getStats(), flows: this.getFlows(500), packets: this._live };
    if (format === 'json') {
      const file = path.join(this.outputDir, `export_${Date.now()}.json`);
      fs.writeFileSync(file, JSON.stringify(data, null, 2));
      return { ok: true, format, file, count: this._live.length };
    }
    // export texte "pcap-ish"
    const file = path.join(this.outputDir, `export_${Date.now()}.txt`);
    const lines = this._live.map((p) => `[${new Date(p.ts).toISOString()}] ${p.proto} ${p.src || '?'}:${p.sport || '?'} -> ${p.dst || '?'}:${p.dport || '?'} ${p.http ? p.http.method + ' ' + p.http.host + p.http.uri : p.dns ? 'dns:' + p.dns : ''}`);
    fs.writeFileSync(file, lines.join('\n'));
    return { ok: true, format, file, count: this._live.length };
  }
}

module.exports = PacketSniffer;
