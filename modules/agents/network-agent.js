/**
 * OMNI Network Agent V2 — analyse réseau & capture localisée
 *
 * Respect strict de l'éthique : la capture réseau ne se fait QUE sur
 * un hôte cible explicitement autorisé par le scope, avec les outils
 * de capture locale (tshark / tcpdump / dumpcap) et une analyse ciblée :
 * topologie, credentials en clair dans les flux HTTP/FTP/Telnet, relations.
 */
'use strict';

const { AgentBase } = require('./base');

class NetworkAgent extends AgentBase {
  constructor(opts = {}) { super({ name: 'network', ...opts }); }
  setConfig(cfg = {}) { this.duration = cfg.duration || 20; this.interface = cfg.interface || null; return this; }

  async execute(target, ctx = {}) {
    const { profile = {} } = ctx;
    const host = profile.ip || this._normalize(target);
    const nmap = this.tool('nmap');
    const isPrivate = this.isInternal(host);

    // 1. Topologie réseau local (découverte passive, nmap -sn)
    if (nmap && isPrivate) {
      const net = host.split('.').slice(0, 3).join('.') + '.0/24';
      this.log(`🌐 Découverte passive du réseau local ${net}…`, 'step');
      const r = await this.run(`nmap -sn -T4 ${net} 2>/dev/null | grep -E "Nmap scan report|MAC Address" | head -80`, { timeout: 120000 });
      const hosts = r.stdout.match(/Nmap scan report for (.+)/g) || [];
      if (hosts.length > 1) {
        this.addFinding({ severity: 'medium', category: 'network-topology', title: `${hosts.length} hôtes actifs sur le réseau local`, detail: r.stdout.slice(0, 1600), target: host, evidence: r.stdout.slice(0, 2800) });
      }
    }

    // 2. Connexions actives vers/depuis la cible (netstat/ss) — non intrusif
    if (isPrivate) {
      const r = await this.run(`ss -tunap 2>/dev/null | grep ${this._ipOnly(host)} | head -30`, { timeout: 15000 });
      if (r.stdout.trim()) {
        this.addFinding({ severity: 'info', category: 'network-connections', title: 'Connexions actives vers/depuis la cible', target: host, evidence: r.stdout.slice(0, 1600) });
      }
    }

    // 3. Capture ciblée (uniquement si explicitement activé dans le scope)
    if (ctx.allowCapture === true) {
      const tshark = this.tool('tshark') || this.tool('dumpcap');
      const tcpdump = this.tool('tcpdump');
      const capTool = tshark || tcpdump || this.tool('dumpcap');
      if (capTool) {
        const iface = this.interface || (await this._defaultIface());
        const capFile = `${this.outputDir}/capture_${this._slug(host)}.pcap`;
        this.log(`📡 Capture ciblée (${this.duration}s) sur ${iface} — filtre host ${host}…`, 'step');
        let r;
        if (tcpdump) {
          r = await this.run(`timeout ${this.duration} tcpdump -i ${iface} host ${host} -w ${capFile} 2>/dev/null; echo done`, { timeout: (this.duration + 20) * 1000 });
        } else if (tshark) {
          r = await this.run(`timeout ${this.duration} tshark -i ${iface} -f "host ${host}" -w ${capFile} -q 2>/dev/null; echo done`, { timeout: (this.duration + 20) * 1000 });
        } else {
          r = await this.run(`timeout ${this.duration} dumpcap -i ${iface} -f "host ${host}" -w ${capFile} -q 2>/dev/null; echo done`, { timeout: (this.duration + 20) * 1000 });
        }
        // Analyse : credentials en clair dans les flux
        const s = await this.run(`tcpdump -nn -r ${capFile} -A 2>/dev/null | grep -iaE "password|passwd|login|user=|authorization: basic" | head -20`, { timeout: 30000 });
        if (s.stdout.trim() && !/Cannot open|read errors/.test(s.stdout)) {
          this.addFinding({ severity: 'high', category: 'network-creds', title: 'Credentials potentiels en clair dans le trafic capturé', target: host, evidence: s.stdout.slice(0, 2000) });
        }
        this.addFinding({ severity: 'info', category: 'network-capture', title: `Capture de ${this.duration}s terminée`, target: host, data: { file: capFile } });
      } else {
        this.log('Aucun outil de capture disponible (tshark/tcpdump/dumpcap)', 'warn');
      }
    }

    return { findings: this.findings, logs: this.logLines };
  }

  _ipOnly(h) { return h.replace(/:.*$/, ''); }
  _normalize(t) { let s = String(t).trim(); s = s.replace(/^https?:\/\//, ''); return s.split('/')[0]; }
  _slug(s) { return String(s).replace(/[^a-zA-Z0-9._-]/g, '_'); }
  async _defaultIface() {
    const r = await this.run(`ip -o -4 route show default 2>/dev/null | awk '{print $5; exit}'`, { timeout: 10000 });
    return r.stdout.trim() || 'any';
  }
}

module.exports = NetworkAgent;