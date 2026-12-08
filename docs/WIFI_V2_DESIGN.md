# WiFi Agent v2 — Design Spec Complet

**Date** : 2026-07-09  
**Status** : DESIGN PHASE  
**Scope** : RECON → TESTING → DEFENSE Engine avec UI Tri-Mode  

---

## 1. Executive Summary

Amélioration complète du WiFi Agent OMNI pour **reconnaissance maximale, testing exhaustif, et défense intelligente**. 

**Trois moteurs parallèles** :
- **RECON** : Découverte complète réseaux, clients, vulns, signal mapping
- **TESTING** : Exploitation WiFi (PMKID, WPA2, WEP, WPS, Evil Twin, MITM)
- **DEFENSE** : Monitoring + IDS-lite + auto-mitigation + forensics

**UI Web** : Tri-mode (Quick | Expert | Analytics) par onglet avec WebSocket temps réel.

**DB** : SQLite (persistent targets, learning history, incidents).

**Installation** : Script automatisé `install-wifi-v2.sh` (détecte OS, installe 25+ outils).

---

## 2. Architecture Modulaire

### 2.1 Structure des fichiers

```
omni/
├── modules/wifi-v2/                    # v2 complète
│   ├── index.js                        # exports main
│   ├── recon-engine.js                 # ~600 lines
│   ├── testing-engine.js               # ~900 lines
│   ├── defense-engine.js               # ~700 lines
│   │
│   ├── core/
│   │   ├── wifi-detector.js            # Interface detection, mode monitor
│   │   ├── packet-sniffer.js           # tcpdump/tshark wrapper
│   │   └── tool-manager.js             # Health checks, auto-install fallback
│   │
│   ├── utils/
│   │   ├── mac-validator.js            # OUI lookup, spoofing detect
│   │   ├── frequency-analyzer.js       # 2.4/5GHz congestion, channels
│   │   ├── encryption-classifier.js    # WEP/WPA/WPA2/WPA3 detection
│   │   ├── performance-metrics.js      # Success rates, timing
│   │   └── threat-classifier.js        # CVSS scoring, attack categorization
│   │
│   ├── db/
│   │   ├── db-init.js                  # SQLite schema
│   │   └── models.js                   # Target, Incident, Learning queries
│   │
│   └── config/
│       └── defaults.json               # Tool paths, thresholds, timeouts
│
├── scripts/
│   └── install-wifi-v2.sh              # ~400 lines, automated setup
│
├── public/
│   ├── wifi-ui.html                    # Tri-mode UI
│   └── wifi-dashboard.js               # Client JS (~1200 lines)
│
└── docs/
    └── WIFI_V2_GUIDE.md                # User guide complet
```

### 2.2 Classement des moteurs

**ReconEngine** (PHASE 1)
```javascript
class ReconEngine {
  async scanNetworks(opts)              // iwlist, nmap ARP
  async enumerateClients(bssid)         // airodump-ng, probe detect
  async mapSignalStrength(iface)        // RSSI heatmap par channel
  async fingerprintEncryption(bssid)    // WEP/WPA/WPA2/WPA3 detect
  async findHiddenSSIDs(iface)          // Probe requests analysis
  async detectRogueAPsPassive(targets) // MAC/channel validation
  async enumerateDNS(essid)             // DNS history, A/AAAA records
  async analyzeChannels(networks)       // Congestion, 2.4/5GHz split
  // Emissions: onTarget(), onClient(), onVulnerability(), onAnalysis()
  // State: targets[], clients[], analysis{}
  // Persist: → SQLite targets table
}
```

**TestingEngine** (PHASE 2)
```javascript
class TestingEngine {
  // PMKID attack chain
  async capturePMKID(bssid, iface)      // hcxdumptool → .pcapng
  async crackPMKID(pcapFile, wordlist)  // hashcat optimized
  
  // WPA2 handshake chain
  async captureHandshake(bssid, iface)  // airodump-ng + deauth trigger
  async crackHandshake(pcapFile, wordlist) // aircrack-ng
  
  // Deauth vulnerability
  async testDeauthVulnerability(bssid)  // aireplay-ng burst test
  
  // Evil Twin deployment
  async deployEvilTwin(essid, channel)  // hostapd + dnsmasq
  async stopEvilTwin()                  // cleanup
  
  // KRACK vulnerability
  async checkKRACKVulnerability(bssid)  // Replay attack simulation
  
  // WEP cracking
  async crackWEP(bssid, iface)          // aircrack-ng FMS attack
  
  // WPS brute-force
  async bruteForceWPS(bssid)            // reaver, bully fallback
  
  // Rogue AP honeypot
  async deployHoneypotAP(essid)         // hostapd-wpe trap
  async harvestCredentials()            // Parse honeypot logs
  
  // MITM orchestration
  async orchestrateMITM(bssid, clientIp) // ARP spoof + intercept
  async interceptHTTP(iface)            // bettercap http.proxy
  async interceptHTTPS(iface)           // mitmproxy transparent mode
  
  // Credential interception
  async captureCredentials()            // Parse HTTP auth, session cookies
  
  // Emissions: onProgress(), onSuccess(), onCracked(), onIntercepted()
  // State: activeAttacks[], results{}
  // Persist: → SQLite attacks, credentials tables
}
```

**DefenseEngine** (PHASE 3)
```javascript
class DefenseEngine {
  // Rogue AP detection
  async detectRogueAPs(targets)         // Continuous scan vs whitelist MAC
  async validateMAC(bssid)              // OUI lookup, spoofing heuristics
  
  // Deauth attack detection
  async detectDeathByThousandCuts(iface) // ARP spike + reconnect patterns
  async analyzeDeauthPackets(pcapFile)  // Deauth frame rate analysis
  
  // Unauthorized client detection
  async monitorNewClients(bssid)        // Watch for unknown MACs
  async alertUnauthorized(mac)          // Threshold-based alerts
  
  // IDS-lite (anomaly detection)
  async detectPortScans(iface)          // Packet analysis (SYN floods, etc.)
  async detectChannelHopping(networks)  // Suspicious frequency switching
  async detectBeaconFlood(iface)        // Fake AP proliferation
  async detectBandwidthSaturation()     // Sudden traffic spike
  
  // Auto-mitigation
  async enableMACFiltering(bssid, whitelist) // Block rogue clients
  async switchChannel(iface, newChannel)    // Hop away from attack
  async forceClientReauth(bssid)             // Disconnect + re-auth
  
  // Threat profiler
  async categorizeThreat(incident)      // Tag as Rogue AP, Deauth, Scan, etc.
  async scoreSeverity(incident)         // CVSS-like 0-10 scale
  
  // Forensics logger
  async logIncident(type, data)         // Persistent incident storage
  async exportForensics(timeRange)      // PCAP + timeline JSON export
  
  // Emissions: onAlert(), onMitigation(), onIncident()
  // State: whitelist[], incidents[], metrics{}
  // Persist: → SQLite incidents, forensics tables
}
```

---

## 3. UI Web — Tri-Mode Design

### 3.1 Layout Principal

```
┌─────────────────────────────────────────────────────────┐
│ OMNI WiFi Agent v2                                      │
├─────────────────────────────────────────────────────────┤
│ [RECON] [TESTING] [DEFENSE] [📊 ANALYTICS]              │
├─────────────────────────────────────────────────────────┤
│ Mode: [🎯 Quick] [⚙️ Expert] [📊 Analytics] ← TOGGLE    │
├─────────────────────────────────────────────────────────┤
│                                                         │
│  LEFT (70%)              │  RIGHT (30%)                 │
│  ─────────────────────   │  ──────────────              │
│  • Main content         │  • Real-time alerts         │
│    - Recon/Test/Def     │  • Live WebSocket updates   │
│    - Tables, forms      │  • Mini graphs/stats        │
│  • Action buttons       │                             │
│  • Logs (collapsible)   │  [REFRESH] [EXPORT]        │
│                         │                             │
└─────────────────────────────────────────────────────────┘
```

### 3.2 RECON Onglet

#### 🎯 Quick Mode
```
┌─ NETWORKS DÉCOUVERTS ──────────────────────┐
│ [🔄 SCAN] [⚙️ FILTERS]                     │
├────────────────────────────────────────────┤
│ ESSID          │ BSSID           │ CH │ ENC│ RSSI │ ACTION
│ FreeWiFi       │ AA:BB:CC:DD:EE  │ 6  │WPA2│ -45  │ [DETAIL] [TEST]
│ HiddenNet      │ XX:YY:ZZ:AA:BB  │ 11 │WEP │ -78  │ [DETAIL] [CRACK]
│ Corporate      │ 11:22:33:44:55  │ 36 │WPA3│ -32  │ [DETAIL] [TEST]
└────────────────────────────────────────────┘
```

#### ⚙️ Expert Mode
```
┌─ ADVANCED RECON CONFIG ─────────────────────┐
│ Interface: [wlan0 ▼]                       │
│ Scan Duration: [30s] Dwell Time: [500ms]  │
│ Probe Mode: [Passive ▼]                   │
│ Band Filter: [Both ▼] (2.4GHz/5GHz)      │
│ Min Signal: [-90dBm] Hidden SSID: [✓]     │
│ DNS Enum: [✓] MAC OUI Lookup: [✓]        │
│                                           │
│ [ADVANCED SCAN] [EXPORT CONFIG]          │
└──────────────────────────────────────────┘

┌─ DETAILED NETWORKS TABLE ──────────────────┐
│ ESSID | BSSID | CH | ENC | CLIENTS | OUI  │
│ ...   │ ...   │... │ ... │ ...     │ ...  │
└──────────────────────────────────────────┘
```

#### 📊 Analytics Mode
```
┌─ SIGNAL HEATMAP (RSSI vs Channel) ─────────┐
│     [Graph: Recharts LineChart]             │
│     X: Channels (1-13), Y: dBm (-90 to 0)  │
│     Multiple networks = multiple lines      │
└────────────────────────────────────────────┘

┌─ CHANNEL CONGESTION ─────────────────────────┐
│     [Graph: BarChart by channel]             │
│     Shows network density per channel        │
└────────────────────────────────────────────┘

┌─ CLIENT TIMELINE ──────────────────────────┐
│     [Graph: TimelineChart]                  │
│     X: Time, Y: Client count              │
│     Stacked by network/encryption          │
└────────────────────────────────────────────┘
```

### 3.3 TESTING Onglet

#### 🎯 Quick Mode
```
┌─ SELECT TARGET ────────────────────────────┐
│ Target Network: [FreeWiFi ▼]              │
│ Target BSSID: AA:BB:CC:DD:EE:FF           │
│ Encryption: WPA2                          │
├────────────────────────────────────────────┤
│ [🚀 PMKID Capture] [🚀 Handshake Capture] │
│ [🚀 Test Deauth] [🚀 Deploy Evil Twin]    │
│ [🔗 MITM Intercept] [🎣 Honeypot AP]      │
│                                            │
│ Status: ⏳ Running... (3/5 phases)        │
│ [⏹️ STOP] [📋 LOGS]                        │
└────────────────────────────────────────────┘
```

#### ⚙️ Expert Mode
```
┌─ PMKID ATTACK CONFIG ──────────────────────┐
│ Capture Duration: [30s]                   │
│ Wordlist: [rockyou.txt ▼] or [Custom...]  │
│ Hashcat Device: [GPU:0 ▼]                 │
│ Rules: [Best64 ▼] [Combine ▼]             │
│ [RUN PMKID CHAIN]                        │
└────────────────────────────────────────────┘

┌─ HANDSHAKE CAPTURE CONFIG ─────────────────┐
│ Deauth Duration: [5s] | Attempts: [3]    │
│ Capture Timeout: [120s]                  │
│ [RUN HANDSHAKE CHAIN]                    │
└────────────────────────────────────────────┘

┌─ EVIL TWIN CONFIG ──────────────────────────┐
│ Clone SSID: [✓] FreeWiFi                   │
│ Broadcast: [✓] Hidden: [◻]                │
│ Channel: [6] [Auto-select ▼]              │
│ DHCP Range: [10.0.0.10-100]               │
│ SSL Strip: [✓] Credential Logging: [✓]    │
│ [DEPLOY EVIL TWIN]                        │
└────────────────────────────────────────────┘

┌─ MITM ORCHESTRATION ────────────────────────┐
│ Target IP: [192.168.1.100]                │
│ Methods: [ARP Spoof ▼] [HTTP Proxy ▼]    │
│ HTTPS Intercept: [✓]                     │
│ Cookie Harvesting: [✓]                   │
│ [START MITM]                              │
└────────────────────────────────────────────┘
```

#### 📊 Analytics Mode
```
┌─ ATTACK SUCCESS TIMELINE ──────────────────┐
│     [LineChart: Success % vs Attack Type]  │
│     PMKID │ Handshake │ Deauth │ WPS │ ... │
└────────────────────────────────────────────┘

┌─ CRACKING PROGRESS ─────────────────────────┐
│     [ProgressBar + ETA]                     │
│     Hashcat: 12.3 GH/s | 42% done | ETA 2h │
└────────────────────────────────────────────┘

┌─ INTERCEPTED CREDENTIALS ──────────────────┐
│     [Table: Protocol | User | Pass | Time] │
│     HTTP  │ admin  │ letmein | 14:32:01   │
│     HTTPS │ john   │ ***     | 14:35:22   │
└────────────────────────────────────────────┘
```

### 3.4 DEFENSE Onglet

#### 🎯 Quick Mode
```
┌─ ACTIVE ALERTS (Real-time WebSocket) ──────┐
│ 🔴 CRITICAL: Rogue AP detected!            │
│    ESSID: "FreeWiFi" BSSID: XX:XX:XX       │
│    MAC OUI: Unknown | Signal: -40 dBm      │
│    [🛑 BLOCK MAC] [⚠️ SWITCH CHANNEL]      │
│                                            │
│ 🟠 HIGH: Deauth attack in progress!        │
│    Rate: 245 frames/sec (THRESHOLD: 50)   │
│    Affected clients: 3                     │
│    [✓ FORCE RE-AUTH] [📊 VIEW GRAPH]      │
│                                            │
│ 🟡 MEDIUM: Unauthorized client joined      │
│    MAC: AA:BB:CC:DD:EE:FF (Unknown OUI)   │
│    [➕ WHITELIST] [🚫 BLOCK]               │
└────────────────────────────────────────────┘

┌─ QUICK ACTIONS ────────────────────────────┐
│ [⚪ MONITORING OFF] | [✓ MONITORING ON]   │
│ [🔒 MAC FILTERING] [🔄 AUTO-HOP CH]      │
│ [📋 INCIDENTS] [💾 EXPORT FORENSICS]      │
└────────────────────────────────────────────┘
```

#### ⚙️ Expert Mode
```
┌─ DEFENSE RULES ────────────────────────────┐
│ Rogue AP Detection: [✓] Threshold: [2 min] │
│ Deauth Detection: [✓] Rate Limit: [50/s]  │
│ Client Monitoring: [✓] Alert Unknown: [✓] │
│ IDS Anomaly: [✓] Sensitivity: [HIGH ▼]    │
│ Auto-Mitigation: [✓] Channel Hop: [✓]    │
│ MAC Filtering Whitelist:                   │
│   [ADD] AA:BB:CC:DD:EE:FF                 │
│   [REMOVE] ...                            │
│ [SAVE RULES] [RESET DEFAULTS]             │
└────────────────────────────────────────────┘

┌─ FORENSICS CONFIG ─────────────────────────┐
│ PCAP Capture: [✓] | Max Size: [1 GB]      │
│ Incident Logging: [✓] Retention: [30 days]│
│ Timeline Export Format: [JSON ▼][CSV]     │
│ [EXPORT INCIDENT #42]                     │
└────────────────────────────────────────────┘
```

#### 📊 Analytics Mode
```
┌─ INCIDENT TIMELINE ─────────────────────────┐
│     [TimelineChart: Incidents over 24h]     │
│     Red dots = Critical, Orange = High      │
│     Click = detail view + PCAP export       │
└────────────────────────────────────────────┘

┌─ THREAT TAXONOMY ──────────────────────────┐
│     [PieChart]                             │
│     Rogue AP: 35% │ Deauth: 40% │ Scan: 25%│
│     [DRILL DOWN]                           │
└────────────────────────────────────────────┘

┌─ INCIDENT DETAILS TABLE ───────────────────┐
│ ID │ Time | Type | Severity | Source | Act│
│ 42 │14:32│Deauth│  HIGH   │192.168 │[Block]
│ 43 │14:35│Rogue │ CRITICAL│XX:XX:XX│[Dism]
└────────────────────────────────────────────┘
```

---

## 4. Techniques Détaillées

### 4.1 RECON

| Technique | Outils | Sortie | Persistance |
|-----------|--------|--------|------------|
| **Network Discovery** | iwlist, iw, nmap ARP | networks[] (SSID, BSSID, CH, ENC, RSSI) | SQLite targets |
| **Client Enumeration** | airodump-ng, arp-scan | clients[] (MAC, power, packets, probe) | SQLite clients |
| **Signal Mapping** | iwlist + aggregate | RSSI heatmap (ch vs dBm) | JSON/Graph export |
| **Encryption Fingerprint** | iwlist parsing | WEP/WPA/WPA2/WPA3 classification | SQLite targets.encryption |
| **Hidden SSID Finder** | airodump-ng probe analysis | SSID recovery from probes | SQLite targets |
| **Rogue AP Detection** | MAC OUI + channel pattern | Spoofing likelihood score | SQLite alerts |
| **DNS Enumeration** | dig, nslookup | A/AAAA records, MX, NS | SQLite dns_history |
| **Channel Analysis** | Aggregate scans | Congestion map (ch 1-13 density) | JSON export |

### 4.2 TESTING

| Technique | Outils | Input | Output | Success Rate Tracking |
|-----------|--------|-------|--------|----------------------|
| **PMKID Capture** | hcxdumptool | Interface, BSSID | .pcapng with PMKID | Tracked per BSSID |
| **PMKID Crack** | hashcat | PMKID pcapng, wordlist | Plaintext PSK | Rate: success/attempts |
| **WPA2 Handshake** | airodump-ng + aireplay-ng | BSSID, channel, clients | .cap with 4-way | Deauth count tracked |
| **Handshake Crack** | aircrack-ng | .cap, wordlist | Plaintext PSK | Rate per wordlist |
| **Deauth Vulnerability** | aireplay-ng | BSSID | Packet count, client response | Boolean (vulnerable Y/N) |
| **Evil Twin AP** | hostapd + dnsmasq | ESSID, channel, interface | Clone AP running | Duration, clients captured |
| **Credential Harvest** | dnsmasq logs, HTTP intercept | Evil Twin AP | Username/password pairs | Count + protocols |
| **KRACK Check** | Custom replay detector | BSSID, capture | Replay vulnerability boolean | CVE-2017-13080 |
| **WEP Crack** | aircrack-ng FMS | IV packets | Plaintext key | Rate: IVs per second |
| **WPS Brute** | reaver, bully | BSSID | PIN + PSK | Rate: attempts/sec |
| **Rogue AP Honeypot** | hostapd-wpe | ESSID + channel | Credential traps | Trap count |
| **MITM — ARP Spoof** | bettercap, arpspoof | Target IP, gateway | ARP cache poisoned | Boolean active |
| **MITM — HTTP Intercept** | bettercap http.proxy | Clients connected | Plaintext traffic logs | Packet count |
| **MITM — HTTPS Intercept** | mitmproxy transparent | Clients connected | Flow logs (encrypted) | Flow count |
| **Credential Intercept** | tshark + pattern matching | Traffic stream | Extracted creds (HTTP auth, cookies) | Count + protocols |

### 4.3 DEFENSE

| Technique | Input | Detection Logic | Output | Action |
|-----------|-------|-----------------|--------|--------|
| **Rogue AP Detector** | Continuous scan results | Compare BSSID vs whitelist MAC OUI | Alert if unknown | Block MAC filter, switch channel |
| **Deauth Detector** | tshark packet analysis | Frame rate > threshold (50/sec) | Alert HIGH | Force re-auth clients |
| **Unauthorized Client** | airodump-ng client list | Compare MAC vs whitelist | Alert MEDIUM | Block MAC or quarantine |
| **Port Scan Detector** | tshark SYN flood pattern | SYN packets > threshold | Alert HIGH | Block source IP |
| **Beacon Flood Detector** | Beacon rate per channel | Beacons > 1000/sec | Alert HIGH | Channel hop |
| **Channel Hopping Detector** | Frequency switch frequency | Hops > 5 in 60sec | Alert MEDIUM | Correlate with attack |
| **Bandwidth Spiker** | Network traffic baseline | Spike > 10× normal | Alert MEDIUM | Throttle or isolate |
| **Threat Categorization** | Incident type + parameters | ML-lite rules (heuristics) | Category + CVSS | Recommend mitigation |
| **Auto-Mitigation** | Alert threshold + config | Severity > HIGH | Action executed | MAC filter added, channel changed |
| **Forensics Logger** | All incidents + packets | Timestamp, type, source, PCAP ref | Incident record | SQLite storage + export |

---

## 5. Persistance & Base de Données

### 5.1 Schema SQLite

```sql
-- Targets: réseaux découverts
CREATE TABLE targets (
  id INTEGER PRIMARY KEY,
  bssid TEXT UNIQUE,
  essid TEXT,
  channel INTEGER,
  frequency REAL,
  encryption TEXT,
  signal_strength INT,
  clients_count INT,
  first_seen DATETIME,
  last_seen DATETIME,
  vulnerabilities TEXT,  -- JSON array
  attack_history TEXT,   -- JSON array
  learned_success_rate FLOAT
);

-- Clients: devices connectés
CREATE TABLE clients (
  id INTEGER PRIMARY KEY,
  mac TEXT UNIQUE,
  oui TEXT,
  power INT,
  packets INT,
  probe_ssids TEXT,
  first_seen DATETIME,
  last_seen DATETIME
);

-- Attacks: log des attaques lancées
CREATE TABLE attacks (
  id INTEGER PRIMARY KEY,
  target_bssid TEXT,
  attack_type TEXT,  -- PMKID, Handshake, Deauth, EvilTwin, MITM, etc.
  status TEXT,       -- running, success, failed
  start_time DATETIME,
  end_time DATETIME,
  result TEXT,       -- JSON: {cracked: true, psk: "...", ...}
  success BOOLEAN
);

-- Incidents: détections défense
CREATE TABLE incidents (
  id INTEGER PRIMARY KEY,
  incident_type TEXT,  -- RogueAP, Deauth, PortScan, Unauthorized, etc.
  severity TEXT,       -- CRITICAL, HIGH, MEDIUM, LOW
  target_bssid TEXT,
  source_ip TEXT,
  source_mac TEXT,
  detected_at DATETIME,
  description TEXT,
  mitigation_applied TEXT,
  pcap_file TEXT
);

-- Learning: historique d'apprentissage
CREATE TABLE learning (
  id INTEGER PRIMARY KEY,
  target_bssid TEXT,
  technique TEXT,
  success_count INT,
  failure_count INT,
  avg_duration INT,
  last_updated DATETIME
);

-- Credentials: identifiants interceptés
CREATE TABLE credentials (
  id INTEGER PRIMARY KEY,
  protocol TEXT,  -- HTTP, HTTPS, FTP, SSH, etc.
  username TEXT,
  password TEXT,
  captured_at DATETIME,
  source_ip TEXT,
  target_net TEXT
);
```

### 5.2 Persistent State

- **targets.db** : SQLite (réseau découverts, clients, historique attaques, learning)
- **intel/profiles/{domain}.json** : Tech fingerprints (réutilisé de v6)
- **config/whitelist.json** : MACs et réseaux connus (chargé au start)
- **logs/wifi-v2.log** : Structured logs avec timestamps, levels
- **exports/{timestamp}/*** : PCAP, incidents JSON, forensics reports

---

## 6. WebSocket Temps Réel

### 6.1 Événements broadcasted

```javascript
// Client WebSocket listener
window.wifiWS.on('message', (evt) => {
  const msg = JSON.parse(evt.data);
  
  // Phase progress
  'RECON.NEW_NETWORK'        → ui.addNetworkRow(msg.network)
  'RECON.NEW_CLIENT'         → ui.addClientRow(msg.client)
  'RECON.SIGNAL_UPDATE'      → ui.updateHeatmap(msg.signals)
  
  // Testing progress
  'TESTING.PMKID_CAPTURED'   → ui.showSuccess('PMKID captured!')
  'TESTING.CRACKING_PROGRESS'→ ui.updateProgressBar(msg.percent, msg.eta)
  'TESTING.PSK_CRACKED'      → ui.showPassword(msg.psk)
  'TESTING.EVIL_TWIN_ACTIVE' → ui.deployBanner('AP cloned, waiting clients...')
  'TESTING.CREDENTIALS_URL'  → ui.linkToCredentials(msg.url)
  
  // Defense alerts
  'DEFENSE.ALERT_ROGUE_AP'   → ui.alertBox('🔴 CRITICAL', msg.description, msg.action)
  'DEFENSE.ALERT_DEAUTH'     → ui.alertBox('🟠 HIGH', msg.description)
  'DEFENSE.MITIGATION_APPLIED'→ ui.logAction('Mac filter applied')
  
  // Log streams
  'LOG.INFO', 'LOG.WARN', 'LOG.ERROR' → ui.appendLog(msg.text)
});
```

---

## 7. Installation Automatisée

### 7.1 Script `install-wifi-v2.sh`

```bash
#!/bin/bash
# install-wifi-v2.sh — Automatic WiFi v2 Toolkit

# 1. OS Detection (Debian/Ubuntu/Kali)
# 2. System Dependencies (apt)
# 3. Python Tools (pip)
# 4. Node.js packages (npm)
# 5. GitHub repos cloning
# 6. Validation & Capability Report
```

**Dépendances installées** :

```
SYSTEM (apt):
  - aircrack-ng (airmon-ng, airodump-ng, aireplay-ng, aircrack-ng)
  - hcxtools (hcxdumptool, hcxhash2cap)
  - hashcat
  - bettercap
  - hostapd, dnsmasq
  - wireshark, tshark, tcpdump
  - reaver, bully (WPS)
  - macchanger
  - nmap, netdiscover
  - ettercap
  - suricata (IDS)
  - fail2ban
  - hostapd-wpe
  - jq

PYTHON (pip):
  - mitmproxy
  - scapy
  - paramiko (SSH)
  - pycryptodome

NODE.JS (npm):
  - recharts (graphiques)
  - sqlite3
  - redis (optionnel)
  - express, ws
  - child_process utilities
```

**GitHub Repos** :
- aircrack-ng/aircrack-ng
- bettercap/bettercap
- hashcat/hashcat
- mitmproxy/mitmproxy
- reaver-wps/reaver-wps
- jqlang/jq

---

## 8. API Routes Nouvelles

```javascript
// RECON
POST   /api/v6/wifi/recon/start              // Scan networks
POST   /api/v6/wifi/recon/analyze            // Signal + encryption analysis
POST   /api/v6/wifi/recon/clients/{bssid}    // Enumerate clients
POST   /api/v6/wifi/recon/hidden             // Find hidden SSIDs
POST   /api/v6/wifi/recon/rogue/{targets}    // Rogue AP detector
POST   /api/v6/wifi/recon/dns/{essid}        // DNS enumeration

// TESTING
POST   /api/v6/wifi/testing/pmkid/capture    // Start PMKID grab
POST   /api/v6/wifi/testing/pmkid/crack      // Start hashcat on PMKID
POST   /api/v6/wifi/testing/handshake/capture// Capture 4-way
POST   /api/v6/wifi/testing/deauth-test      // Deauth vulnerability
POST   /api/v6/wifi/testing/evil-twin/deploy // Deploy rogue AP
POST   /api/v6/wifi/testing/evil-twin/stop   // Stop rogue AP
POST   /api/v6/wifi/testing/krack-check      // KRACK vulnerability
POST   /api/v6/wifi/testing/wep-crack        // WEP FMS attack
POST   /api/v6/wifi/testing/wps-bruteforce   // WPS PIN brute
POST   /api/v6/wifi/testing/honeypot/deploy  // hostapd-wpe
POST   /api/v6/wifi/testing/mitm/start       // ARP spoof + intercept
POST   /api/v6/wifi/testing/mitm/stop        // Stop MITM
GET    /api/v6/wifi/testing/status           // Current attack status

// DEFENSE
POST   /api/v6/wifi/defense/start            // Start monitoring
POST   /api/v6/wifi/defense/stop             // Stop monitoring
GET    /api/v6/wifi/defense/alerts           // Active alerts
POST   /api/v6/wifi/defense/mitigate         // Apply mitigation
POST   /api/v6/wifi/defense/whitelist/add    // Add MAC to whitelist
POST   /api/v6/wifi/defense/whitelist/remove // Remove MAC
GET    /api/v6/wifi/forensics                // Incident timeline
POST   /api/v6/wifi/forensics/export         // Export PCAP + JSON

// TOOLS
GET    /api/v6/wifi/tools/status             // Capabilities report
POST   /api/v6/wifi/tools/install            // Auto-install missing
GET    /api/v6/wifi/tools/info               // Tool versions + paths
```

---

## 9. Implementation Phases

### Phase 1: RECON Engine
- Duration: ~3 days
- Core: network-scanner, client-enumerator, signal-mapper, encryption-classifier
- DB + API routes for RECON
- UI: Quick + Expert + Analytics modes

### Phase 2: TESTING Engine
- Duration: ~5 days
- PMKID chain, Handshake chain, Deauth, Evil Twin, MITM orchestration
- Cracking integrations (hashcat, aircrack-ng)
- Credential interception
- API routes for TESTING
- Progress tracking + WebSocket events

### Phase 3: DEFENSE Engine
- Duration: ~4 days
- Rogue AP detector, Deauth detector, IDS-lite, Auto-mitigation
- Threat categorization + Forensics logger
- API routes for DEFENSE
- Alert system + WebSocket events

### Phase 4: UI + Installation
- Duration: ~3 days
- Tri-mode dashboard (Quick/Expert/Analytics)
- WebSocket integration
- install-wifi-v2.sh script
- Documentation + User guide

---

## 10. Success Criteria

✅ Reconnaissance complète en < 5 min (50+ networks detected)
✅ All 15+ testing techniques functional
✅ Real-time alerts on defense (< 2sec latency)
✅ UI tri-mode with smooth transitions
✅ Auto-install script 100% pass rate on target OS
✅ SQLite persistence across sessions
✅ WebSocket live updates (no lag)
✅ Learning system tracking success rates
✅ Forensics export (PCAP + timeline JSON)

---

## 11. Known Risks & Mitigations

| Risk | Mitigation |
|------|-----------|
| Root required for some tools | Provide sudo wrapper + permission checks |
| Interface conflicts (mon mode) | Backup original mode, restore on exit |
| Tool version incompatibility | Auto-install specific versions via install script |
| False positives in IDS | Configurable thresholds, operator override |
| DB corruption on crash | Periodic backups, transaction safety |
| WiFi driver limitations | Fallback to software implementations, driver detection |

---

## 12. File Sizing (Estimated)

| File | Lines | Complexity |
|------|-------|-----------|
| recon-engine.js | 600 | High |
| testing-engine.js | 900 | Very High |
| defense-engine.js | 700 | High |
| wifi-detector.js | 150 | Medium |
| packet-sniffer.js | 200 | High |
| tool-manager.js | 300 | Medium |
| utils/ (5 files) | 600 | Medium |
| db/models.js | 400 | Medium |
| public/wifi-dashboard.js | 1200 | High |
| public/wifi-ui.html | 400 | Low |
| scripts/install-wifi-v2.sh | 400 | Medium |
| **TOTAL** | **~6450** | **Complex** |

---

## Conclusion

**WiFi Agent v2** = Complete ecosystem for wireless security testing + defense + learning. Tri-mode UI ensures both ease-of-use (Quick) and professional depth (Expert + Analytics). Modular architecture enables independent maintenance and future extensions.

**Next Step**: writing-plans for implementation roadmap.
