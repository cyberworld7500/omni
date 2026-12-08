#!/usr/bin/env node
/**
 * WiFi MITM Tools Installer
 * Détection, installation et validation des outils nécessaires
 */
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const TOOLS = {
  aircrack: {
    name: 'aircrack-ng',
    bins: ['airmon-ng', 'airodump-ng', 'aireplay-ng', 'aircrack-ng', 'airodump-ng'],
    pkg: 'aircrack-ng',
    desc: 'Suite de cracking WiFi (moniteur, capture, déauth)'
  },
  bettercap: {
    name: 'bettercap',
    bins: ['bettercap'],
    pkg: 'bettercap',
    altPkg: 'bettercap',
    desc: 'Framework MITM multi-protocole (HTTP, HTTPS, DNS, etc.)'
  },
  hostapd: {
    name: 'hostapd',
    bins: ['hostapd'],
    pkg: 'hostapd',
    desc: "Point d'accès WiFi pour Evil Twin"
  },
  dnsmasq: {
    name: 'dnsmasq',
    bins: ['dnsmasq'],
    pkg: 'dnsmasq',
    desc: 'DHCP/DNS pour le réseau Evil Twin'
  },
  mitmproxy: {
    name: 'mitmproxy',
    bins: ['mitmproxy', 'mitmdump'],
    pkg: 'mitmproxy',
    pipPkg: 'mitmproxy',
    desc: "Proxy d'interception HTTPS"
  },
  hcxtools: {
    name: 'hcxtools',
    bins: ['hcxdumptool', 'hcxhash2cap', 'hcxpcaptool'],
    pkg: 'hcxtools',
    desc: 'Capture et conversion de handshakes WiFi'
  },
  hashcat: {
    name: 'hashcat',
    bins: ['hashcat'],
    pkg: 'hashcat',
    desc: 'Cracking de handshakes PMKID/WPA'
  },
  beef: {
    name: 'beef-xss',
    bins: ['beef-xss', 'beef'],
    pkg: 'beef-xss',
    desc: 'Browser Exploitation Framework (hooks MITM)'
  },
  nmap: {
    name: 'nmap',
    bins: ['nmap'],
    pkg: 'nmap',
    desc: 'Scanner réseau'
  },
  netdiscover: {
    name: 'netdiscover',
    bins: ['netdiscover'],
    pkg: 'netdiscover',
    desc: 'Découverte de périphériques réseau'
  },
  tshark: {
    name: 'tshark',
    bins: ['tshark'],
    pkg: 'tshark',
    desc: 'Capture et analyse de paquets'
  },
  ettercap: {
    name: 'ettercap',
    bins: ['ettercap'],
    pkg: 'ettercap-text-only',
    desc: 'ARP spoofing et MITM legacy'
  }
};

class WiFiToolsInstaller {
  constructor() {
    this.results = {};
    this.logs = [];
  }

  log(msg, level = 'info') {
    const entry = { time: Date.now(), level, message: `[WIFI-INSTALL] ${msg}` };
    this.logs.push(entry);
    return entry;
  }

  checkBinary(bin) {
    try {
      const p = execSync(`which ${bin} 2>/dev/null`, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      return p || null;
    } catch { return null; }
  }

  detectAll() {
    this.log('Scanning for installed WiFi tools...');
    const status = {};

    for (const [key, tool] of Object.entries(TOOLS)) {
      const installed = tool.bins.map(b => ({ bin: b, path: this.checkBinary(b) }));
      const anyInstalled = installed.some(i => i.path);
      const primaryPath = installed.find(i => i.path);

      status[key] = {
        name: tool.name,
        installed: anyInstalled,
        path: primaryPath ? primaryPath.path : null,
        bins: installed,
        desc: tool.desc,
        pkg: tool.pkg
      };
    }

    // Détection interfaces WiFi
    try {
      const out = execSync('iwconfig 2>/dev/null', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      const interfaces = [];
      out.split('\n').forEach(line => {
        const m = line.match(/^(\S+(?:wlan\d+|wlx\S+|wlp\d+s\d+))/);
        if (m) {
          interfaces.push({
            iface: m[1],
            mode: line.includes('Mode:Monitor') ? 'monitor' : 'managed',
            chipset: 'unknown'
          });
        }
      });
      status._interfaces = interfaces;
    } catch { status._interfaces = []; }

    // Détection interfaces avec iw
    try {
      const out = execSync('iw dev 2>/dev/null', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      const ifaces = [];
      out.split('\n').forEach(line => {
        const m = line.match(/\s+Interface\s+(\S+)/);
        if (m) ifaces.push(m[1]);
      });
      status._iwInterfaces = ifaces;
    } catch { status._iwInterfaces = []; }

    this.results = status;
    const count = Object.values(status).filter(s => s.installed).length;
    this.log(`Detection complete: ${count}/${Object.keys(TOOLS).length} tools available.`);
    if (status._interfaces.length > 0) {
      this.log(`WiFi interfaces found: ${status._interfaces.map(i => i.iface).join(', ')}`);
    } else {
      this.log('No WiFi interfaces detected.', 'warn');
    }
    return status;
  }

  async installTool(key) {
    const tool = TOOLS[key];
    if (!tool) return { ok: false, error: `Unknown tool: ${key}` };

    if (this.results[key] && this.results[key].installed) {
      return { ok: true, key, status: 'already_installed' };
    }

    this.log(`Installing ${tool.name}...`);

    try {
      if (tool.pipPkg) {
        execSync(`pip3 install ${tool.pipPkg} 2>&1`, { stdio: 'pipe', timeout: 120000 });
      } else {
        execSync(`apt-get install -y ${tool.pkg} 2>&1`, { stdio: 'pipe', timeout: 120000 });
      }

      const check = this.checkBinary(tool.bins[0]);
      if (this.results[key]) {
        this.results[key].installed = !!check;
        this.results[key].path = check;
      }
      this.log(`${tool.name} installed.`);
      return { ok: true, key, status: check ? 'installed' : 'install_attempted' };
    } catch (e) {
      this.log(`${tool.name} install failed: ${e.message}`, 'error');
      return { ok: false, key, error: e.message };
    }
  }

  async installAll(onProgress) {
    const missing = Object.keys(TOOLS).filter(k => !this.results[k] || !this.results[k].installed);
    this.log(`Installing ${missing.length} missing tools...`);
    const results = [];
    for (const key of missing) {
      const r = await this.installTool(key);
      results.push(r);
      if (onProgress) onProgress({ key, ...r, total: missing.length, current: results.length });
    }
    const ok = results.filter(r => r.ok).length;
    this.log(`Install complete: ${ok}/${missing.length}`);
    return results;
  }

  getCapabilities() {
    return {
      monitorMode: !!(this.results.aircrack && this.results.aircrack.installed && this.results._interfaces.length > 0),
      packetInjection: !!(this.results.aircrack && this.results.aircrack.installed),
      handshakeCapture: !!(this.results.aircrack && this.results.aircrack.installed),
      evilTwin: !!(this.results.hostapd && this.results.hostapd.installed && this.results.dnsmasq && this.results.dnsmasq.installed),
      mitmHTTP: !!(this.results.bettercap && this.results.bettercap.installed),
      mitmHTTPS: !!(this.results.mitmproxy && this.results.mitmproxy.installed),
      arpSpoof: !!(this.results.ettercap && this.results.ettercap.installed)
    };
  }

  getLogs() {
    return this.logs;
  }
}

module.exports = WiFiToolsInstaller;