# 🤖 OMNI Agent Pentest v1.0 - Guide Complet

## Vue d'ensemble

L'**OMNI Agent** est un agent pentesting autonome avec:
- ✅ **Mémoire persistante** (apprentissage multi-sessions)
- ✅ **Entraînement pentest** (60+ techniques + 4 chaînes d'exploitation)
- ✅ **Pilote OMNI V6** (localhost:3000)
- ✅ **Auto-optimisation** (adapte stratégies basées sur succès/échecs)

---

## 🚀 Installation & Démarrage

### 1. Vérifier que OMNI GUI est lancé
```bash
ps aux | grep omni-gui
# ou
curl http://localhost:3000/api/v6/status
```

### 2. Lancer l'agent
```bash
# Rendre exécutable
chmod +x /home/mass/pentest/omni/omni-pentest-agent.js

# Voir l'aide
node omni-pentest-agent.js

# Ou en alias global
alias omni-agent="node /home/mass/pentest/omni/omni-pentest-agent.js"
```

---

## 📋 Commandes Disponibles

### **1. Lancer un Scan**
```bash
node omni-pentest-agent.js scan http://target.com
node omni-pentest-agent.js scan http://192.168.1.100:8080
```

**Ce que ça fait:**
- Lance un scan OMNI V6 sur la cible
- Enregistre la cible en mémoire
- Récupère les findings (vulnérabilités)
- **Génère automatiquement les chaînes d'exploitation**
- Sauvegarde les résultats

**Output exemple:**
```json
{
  "sessionId": "sess-123abc",
  "findings": [
    {
      "type": "SQL_INJECTION",
      "severity": "CRITICAL",
      "title": "Union-Based SQLi on ?id parameter"
    }
  ],
  "chains": [
    {
      "id": "SQLi-to-RCE",
      "probability": 0.85,
      "impact": "CRITICAL"
    }
  ],
  "summary": {
    "total": 8,
    "critical": 2,
    "high": 3,
    "medium": 2,
    "low": 1
  }
}
```

---

### **2. Apprentissage Automatique**
```bash
node omni-pentest-agent.js learn
```

**Ce que ça fait:**
- Analyse TOUS les findings stockés
- Identifie les **patterns récurrents**
- Calcule la sévérité moyenne par type
- Met à jour la stratégie de pentest

**Output:**
```
🧠 Agent en mode apprentissage...
✅ 12 patterns appris
- SQL_INJECTION (freq: 5, avg_severity: 4.8)
- XSS (freq: 3, avg_severity: 4.2)
- BROKEN_AUTH (freq: 4, avg_severity: 4.9)
```

---

### **3. Voir la Mémoire**
```bash
node omni-pentest-agent.js memory
```

**Output:**
```
🧠 MÉMOIRE AGENT OMNI
══════════════════════════════════════════════
📍 Cibles: 3
🔍 Findings: 12
⛓️  Chaînes: 4
✅ Techniques réussies: 8
❌ Techniques échouées: 2
🧠 Patterns appris: 5
📊 Scans: 3
```

---

### **4. Générer un Rapport**
```bash
node omni-pentest-agent.js report
```

**Génère:**
- Fichier: `omni-agent-report-{timestamp}.json`
- Contient: Stats globales, top techniques, patterns appris
- Affiche résumé en console

---

### **5. Stratégie de Pentest**
```bash
node omni-pentest-agent.js strategy http://target.com
```

**Output:**
```json
{
  "priority_techniques": ["SQLI", "XSS", "LFI"],
  "avoid_techniques": ["BRUTE_FORCE"],
  "learned_patterns": [
    {"type": "SQLI", "frequency": 5},
    {"type": "BROKEN_AUTH", "frequency": 4}
  ],
  "historical_success_rate": 85.5,
  "recommended_payload_encoding": "mixed",
  "recommended_timing": {
    "delay_between_requests": "2-5s",
    "request_jitter": true,
    "user_agent_rotation": true
  }
}
```

---

### **6. Gestion de la Mémoire**

#### Exporter la mémoire
```bash
node omni-pentest-agent.js export my-memory-backup.json
```

#### Importer une mémoire
```bash
node omni-pentest-agent.js import my-memory-backup.json
```

#### Réinitialiser (danger!)
```bash
node omni-pentest-agent.js clear-memory
```

---

## 🧠 Comment Fonctionne l'Apprentissage?

### Cycle d'Apprentissage
```
1. SCAN → Détecte vulnérabilités
2. STOCKAGE → Enregistre en mémoire
3. ANALYSE → Identifie patterns
4. ADAPTATION → Optimize stratégie
5. PROCHAINE SCAN → Utilise nouvelle stratégie
```

### Fichier Mémoire
```
~/.omni-agent-memory.json

Structure:
{
  "targets": [],              # Cibles scannées
  "findings": [],             # Toutes les vulnérabilités trouvées
  "chains": [],               # Chaînes d'exploitation générées
  "successful_techniques": [], # Techniques qui ont marché
  "failed_techniques": [],     # Techniques échouées
  "learned_patterns": [],      # Patterns identifiés
  "scan_history": []           # Historique des scans
}
```

---

## 📈 Cas d'Usage

### Scenario 1: Pentest Simple
```bash
# Session 1
node omni-pentest-agent.js scan http://target.com
node omni-pentest-agent.js report

# Résultats automatiquement sauvegardés
```

### Scenario 2: Pentest Multi-Cibles avec Apprentissage
```bash
# Scan cible 1
node omni-pentest-agent.js scan http://target1.com

# Scan cible 2 (l'agent s'adapte!)
node omni-pentest-agent.js scan http://target2.com

# Apprentissage après deux targets
node omni-pentest-agent.js learn

# Voir la stratégie pour target3
node omni-pentest-agent.js strategy http://target3.com
```

### Scenario 3: Préservation de Données Entre Sessions
```bash
# Session 1 (mardi)
node omni-pentest-agent.js scan http://target.com
node omni-pentest-agent.js export pentest-tuesday.json

# Session 2 (mercredi) - continuer le travail
node omni-pentest-agent.js import pentest-tuesday.json
node omni-pentest-agent.js learn
node omni-pentest-agent.js report
```

---

## 🎯 Techniques Disponibles dans la KB

L'agent connaît **60+ techniques** :

### Injection
- SQL Injection (7 variantes)
- Command Injection
- LDAP Injection
- NoSQL Injection

### Contrôle d'Accès
- Broken Authentication
- Weak Password
- Session Fixation
- JWT Manipulation

### Traversal & Inclusion
- Path Traversal (LFI)
- Remote File Inclusion (RFI)
- XXE Injection

### Cross-Site Scripting
- Reflected XSS
- Stored XSS
- DOM-based XSS

### Business Logic
- Price Manipulation
- Race Conditions
- Improper Access Control

---

## ⛓️ Chaînes d'Exploitation Disponibles

### 1. SQLi → RCE (0.75 probabilité)
```
1. Identifier la BD (MySQL/PostgreSQL/Oracle)
2. Exploiter SQLi pour lire fichiers
3. Trouver du webroot
4. Écrire un webshell avec INTO OUTFILE
5. Exécuter des commandes via le shell
```

### 2. XSS Stocké → Session Hijacking (0.85 probabilité)
```
1. Trouver un point de stockage XSS
2. Injecter un voleur de cookies
3. Attendre qu'un admin visite
4. Récupérer session token
5. Accès admin directement
```

### 3. LFI → RCE (0.65 probabilité)
```
1. Énumérer fichiers sensibles
2. Lire les logs Apache/Nginx
3. Injecter du code dans User-Agent
4. Inclure le logfile via LFI
5. Code exécuté! RCE
```

### 4. Auth Faible → Escalade de Privilèges (0.9 probabilité)
```
1. Identifier comptes par défaut
2. Tester identifiants communs
3. Accès utilisateur/admin
4. Utiliser fonctions admin
5. Root/Admin système
```

---

## 🔧 Configuration Avancée

### Par défaut:
```javascript
{
  headless: true,      // Mode interactif désactivé
  stealth: true,       // Evasion WAF activée
  encoding: "mixed",   // Encodage des payloads
  timing: "stealth"    // Délais entre requêtes
}
```

### Personnaliser (dans le code):
```javascript
await agent.scanTarget('http://target.com', {
  headless: false,     // Mode interactive
  stealth: false,      // Pas d'evasion (test interne)
  encoding: "hex",     // Hex encoding uniquement
  timing: "aggressive" // Pas de délais
});
```

---

## 📊 Exemple de Rapport Complet

```json
{
  "timestamp": "2025-07-02T14:30:00Z",
  "agent_stats": {
    "targets_scanned": 3,
    "total_findings": 12,
    "successful_techniques": 8,
    "learned_patterns": 5
  },
  "top_techniques": [
    "SQL_INJECTION",
    "XSS_STORED",
    "BROKEN_AUTH",
    "LFI",
    "XXPSE"
  ],
  "findings_by_severity": {
    "critical": 2,
    "high": 3,
    "medium": 5,
    "low": 2
  },
  "learned_patterns": [
    {
      "type": "SQL_INJECTION",
      "frequency": 5,
      "avg_severity": 4.8,
      "variations": ["Union-based", "Time-based", "Error-based"]
    }
  ]
}
```

---

## 🚨 Troubleshooting

### Erreur: "Cannot reach OMNI API"
```bash
# Vérifier que GUI est lancé
node omni-gui.js &

# Vérifier le port
netstat -an | grep 3000
```

### Erreur: "Timeout"
```bash
# OMNI met du temps, augmenter le timeout
# Éditer le fichier et changer: maxWait: 120000 → 300000
```

### Mémoire trop lourde?
```bash
# Exporter puis réinitialiser
node omni-pentest-agent.js export large-backup.json
node omni-pentest-agent.js clear-memory

# Réimporter plus tard
node omni-pentest-agent.js import large-backup.json
```

---

## 🔐 Sécurité & Légalité

⚠️ **IMPORTANT:**
- n'utiliser que sur des **systèmes autorisés**
- Avoir un **ROE (Rules of Engagement)** signé
- Documenter tous les tests
- Ne jamais modifier/détruire de données

---

## 📝 Logs & Debugging

Les logs sont affichés en live:
```bash
# En foreground (vous voyez les logs)
node omni-pentest-agent.js scan http://target.com

# En background avec logs
nohup node omni-pentest-agent.js scan http://target.com \
  > /tmp/omni-agent.log 2>&1 &

# Voir les logs
tail -f /tmp/omni-agent.log
```

---

## 🎓 Prochaines Étapes

1. **Lancer votre premier scan:**
   ```bash
   node omni-pentest-agent.js scan http://localhost:8000
   ```

2. **Laisser l'agent apprendre:**
   ```bash
   node omni-pentest-agent.js learn
   ```

3. **Voir les résultats:**
   ```bash
   node omni-pentest-agent.js report
   ```

4. **Adapter la stratégie:**
   ```bash
   node omni-pentest-agent.js strategy http://localhost:8000
   ```

---

**Questions? Besoin d'aide?**
Tous les findings sont sauvegardés dans `.omni-agent-memory.json` 🧠
