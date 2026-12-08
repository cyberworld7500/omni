# OMNI Pentest v8

**Plateforme autonome de pentest — 15 agents IA, cracking de hash, WiFi MITM, exploitation de wallets crypto.**

[![Version](https://img.shields.io/badge/version-8.0.0-00d9ff)](https://github.com/cyberworld7500/omni)
[![Node](https://img.shields.io/badge/node-%3E%3D22-brightgreen)](https://nodejs.org)
[![License](https://img.shields.io/badge/license-UNLICENSED-red)](LICENSE)

---

## Interface web pro

OMNI v8 inclut une **interface web dark-theme** avec :

| Onglet | Fonctionnalité |
|---|---|
| **Dashboard** | Lancement rapide de scan, KPIs, statut |
| **Scans & Ops** | Orchestration de pentest multi-cibles |
| **AI Engine V6** | Agent IA autonome (Phantom Brain V6) |
| **MassCrack** | Audit de masse : SQLi, RCE, credentials |
| **WiFi MITM** | Attaques WiFi, capture PMKID, WPA handshake |
| **Crypto Wallets** | Détection et sweep de wallets (BTC, ETH, BIP39) |
| **Hash & Crack** | John the Ripper + THC Hydra intégrés |
| **Sous-domaines** | Subdomain discovery, DNS resolver |
| **Boîte à Outils** | 20+ pentest tools accessibles en 1 clic |
| **Arsenal** | Bibliothèque d'exploits, guides techniques |
| **Graphe Réseau** | Visualisation réseau interactive |
| **Résultats** | Findings, KPIs, historique, export JSON |
| **Rapports** | Rapports automatiques, markdown, JSON |
| **Logs** | Logs temps réel WebSocket |
| **Guides** | 100+ guides pentest interactifs |

---

## Installation rapide

Sur une machine Debian, Ubuntu ou Kali neuve, cette commande unique installe
Git, clone OMNI, puis installe Node.js 22 LTS, les dépendances système et les
outils :

```bash
curl -fsSL https://raw.githubusercontent.com/cyberworld7500/omni/main/bootstrap.sh | bash
```

Puis :

```bash
cd ~/omni && npm start
# Interface : http://localhost:3000
```

Le bootstrap est configurable sans modifier le script :

```bash
# Installation minimale après le clone
OMNI_INSTALL_PROFILE=core "$HOME/omni/bootstrap.sh"

# Autre dossier ou fork GitHub
OMNI_INSTALL_DIR="$HOME/apps/omni" OMNI_REPO_URL="https://github.com/OWNER/omni.git" \
  curl -fsSL https://raw.githubusercontent.com/cyberworld7500/omni/main/bootstrap.sh | bash
```

### Installation après un clone manuel

```bash
git clone https://github.com/cyberworld7500/omni.git
cd omni
./install.sh --full
```

### Systèmes pris en charge

- Debian 12+, Ubuntu 22.04+ ou Kali Linux
- `sudo` et une connexion Internet pendant l'installation
- Les autres systèmes peuvent lancer l'application avec Node.js 22+, mais
  l'installation automatique des outils système n'y est pas prise en charge.

### Ce que `install.sh` installe

| Catégorie | Outils |
|---|---|
| **Runtime** | Node.js 22 LTS, npm, Python 3, pipx, Go, Git |
| **APT** | nmap, masscan, john, hydra, hashcat, sqlmap, tcpdump, tshark, aircrack-ng, mitmproxy, whatweb, nikto et clients réseau |
| **Go** | subfinder, nuclei, httpx, naabu, katana, gobuster, ffuf, assetfinder, gau, dalfox, gf, dnsx, hakrawler, gospider |
| **Python** | impacket, dirsearch, wafw00f, sslyze, bloodhound, ldapdomaindump, commix, pwntools, arjun, uro, apkleaks |
| **Node** | fastify, ws, dotenv, axios, ethers, bitcoinjs, playwright, socket.io |
| **Dépôts tiers** | SecLists, PayloadsAllTheThings, fuzzdb, PEASS-ng, testssl.sh, jwt_tool, Exploit-DB, nuclei-templates, Responder |

Les projets tiers ne sont pas copiés dans ce dépôt : `install-tools.sh` les
télécharge depuis leurs dépôts officiels dans `tools/external/`, afin de
respecter leurs mises à jour et leurs licences.

---

## Architecture

```
omni/
├── omni-gui.js              # Serveur web principal (Fastify + WebSocket)
├── omni-agent-v6.js         # Agent autonome Phantom Brain V6
├── install.sh               # Installation automatique
├── package.json             # Dépendances Node
├── modules/                 # 90+ modules de pentest
│   ├── hash-cracker-pro.js      # John the Ripper + THC Hydra
│   ├── mass-cracker-pro.js      # Audit de masse automatisé
│   ├── phantom-brain-v6.js      # Agent IA autonome
│   ├── crypto-wallet-hunter.js  # Détection wallets crypto
│   ├── wifi-mitm-engine.js      # Attaques WiFi
│   ├── subdomain-generator.js   # Subdomain discovery
│   ├── stealth-engine-pro.js    # WAF bypass 6 couches
│   ├── orchestrator-contextual.js # Chaînage d'exploits
│   └── ... (80+ autres modules)
├── public/                  # Interface web SPA
│   ├── index.html           # 16 vues, dark theme
│   ├── app.js               # Contrôleur JS (~4500 lignes)
│   ├── style.css            # Design system CSS
│   └── wallet-view.js       # Widget wallets crypto
├── opsec/                   # Nettoyage post-exploitation
├── intel/                   # Reconnaissance OSINT
└── exfil/                   # Parsers d'exfiltration
```

---

## Utilisation

### Interface web
```bash
npm start
# Puis ouvrir http://localhost:3000
```

### Cracking de hash (API)
```bash
# Identifier un hash
curl -X POST http://localhost:3000/api/hash/identify \
  -H 'Content-Type: application/json' \
  -d '{"hash":"5f4dcc3b5aa765d61d8327deb882cf99"}'

# Lancer John the Ripper
curl -X POST http://localhost:3000/api/hash/john/start \
  -H 'Content-Type: application/json' \
  -d '{"hash":"5f4dcc3b5aa765d61d8327deb882cf99","format":"raw-md5","mode":"wordlist","wordlist":"/usr/share/wordlists/rockyou.txt"}'

# Lancer THC Hydra
curl -X POST http://localhost:3000/api/hash/hydra/start \
  -H 'Content-Type: application/json' \
  -d '{"target":"192.168.1.1","service":"ssh","username":"admin","password":"rockyou.txt","passMode":"wordlist"}'
```

### Agent autonome
```bash
node omni-agent-v6.js scan https://target.com
```

---

## Routes API principales

| Méthode | Route | Description |
|---|---|---|
| POST | `/api/scan/start` | Lancer un scan complet |
| GET | `/api/status` | Statut du serveur |
| POST | `/api/hash/identify` | Identifier format de hash |
| POST | `/api/hash/john/start` | Lancer John the Ripper |
| GET | `/api/hash/john/status/:id` | Statut session John |
| POST | `/api/hash/hydra/start` | Lancer THC Hydra |
| GET | `/api/results/findings` | Liste des findings |
| GET | `/api/results/summary` | Résumé KPIs |
| GET | `/api/results/export` | Export JSON |
| GET | `/api/subdomain/start` | Subdomain discovery |
| POST | `/api/wallets/scan` | Scan wallets crypto |
| POST | `/api/hash/generate` | Générer des hash (MD5/SHA/NTLM/MySQL/PBKDF2…) |
| POST | `/api/hash/verify` | Vérifier un hash contre un mot de passe |
| POST | `/api/hash/wordlist` | Cracker hors-ligne (wordlist vs hash cibles) |
| POST | `/api/sniffer/start` | Démarre la capture paquets (tshark/tcpdump/node) |
| POST | `/api/sniffer/stop` | Arrête la capture |
| GET | `/api/sniffer/live` | Paquets & stats temps réel |
| POST | `/api/logs/detect` | Détecter les chemins de logs exposés sur une cible |
| POST | `/api/logs/analyze` | Analyser un log (format, IPs, anomalies, secrets) |
| POST | `/api/logs/sensitive` | Scanner des données sensibles dans un log |
| POST | `/api/ports/scan` | Scan de ports pure-Node (sans root) |
| POST | `/api/ports/banner` | Banner grabbing de service |
| POST | `/api/wifi/networks` | Scan WiFi aérien (iwlist/airodump) |
| WS | `/ws` | WebSocket temps réel (évents `sniff`, `sniff-status`) |

---

## Fondations — Agents IA

| Agent | Description |
|---|---|
| **Phantom Brain V6** | Orchestrateur IA autonome |
| **Chain Builder** | Construction de chaînes d'exploit |
| **Stealth Engine Pro** | Évasion WAF 6 couches |
| **Target Profiler** | Profilage de cible |
| **Cloud Assessor** | Évaluation infra cloud |
| **Intel Amplifier** | OSINT et reconnaissance |
| **RAG Memory** | Mémoire persistante vectorielle |
| **Post-Exploit Mini** | Post-exploitation automatisée |

---

## Utilisation professionnelle

Cet outil est destiné **exclusivement** aux professionnels de la cybersécurité pour des tests d'intrusion autorisés.

---

**OMNI LOGICIEL by Paranoid Technology — v8.0**
