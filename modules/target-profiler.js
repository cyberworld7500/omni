#!/usr/bin/env node
/**
 * Target Profiler v1 — Moteur de classification contextuelle
 *
 * Analyse les résultats de Phase 1 (recon) et Phase 2 (probe) pour
 * déterminer le TYPE de cible et ajuster dynamiquement le pipeline.
 *
 * 8 types supportés avec scoring heuristique + enrichment LLM optionnel
 */
const fs = require('fs');
const path = require('path');

class TargetProfiler {
  constructor(config = {}) {
    this.brain = config.brain || null;
    this.confidenceThreshold = config.confidenceThreshold || 0.4;
    this.fallbackType = config.fallbackType || 'generic';

    // Signatures heuristiques pour chaque type
    this.signatures = {
      wordpress: {
        patterns: {
          endpoints: [/\/wp-content/, /\/wp-admin/, /\/wp-json/, /\/xmlrpc/, /\/wp-includes/],
          tech: [/wordpress/i, /wp-content/, /wp-plugin/],
          headers: [/x-powered-by:.*wordpress/i, /link:.*wp-json/i]
        },
        weight: 30
      },
      ecommerce: {
        patterns: {
          endpoints: [/\/cart/, /\/checkout/, /\/product/, /\/add-to-cart/, /\/shop/, /\/order/, /\/payment/],
          tech: [/woocommerce/i, /magento/i, /shopify/i, /prestashop/i],
          subdomains: [/shop\./, /store\./, /checkout\./]
        },
        weight: 25
      },
      banking: {
        patterns: {
          endpoints: [/\/login/, /\/transfer/, /\/account/, /\/transaction/, /\/otp/, /\/2fa/, /\/auth/, /\/balance/, /\/statement/],
          headers: [/strict-transport-security/i, /x-frame-options:.*deny/i],
          subdomains: [/bank\./, /secure\./, /online\./, /ib\./, /ebanking\./]
        },
        weight: 35
      },
      saas: {
        patterns: {
          endpoints: [/\/signup/, /\/register/, /\/subscription/, /\/dashboard/, /\/pricing/, /\/billing/, /\/tenant/, /\/workspace/],
          tech: [/react/i, /next\.js/i, /vue/i, /angular/i, /graphql/i],
          headers: [/x-request-id/i, /x-trace-id/i]
        },
        weight: 20
      },
      api: {
        patterns: {
          endpoints: [/\/api\//, /\/v[0-9]\//, /\/graphql/, /\/swagger/, /openapi\.json/, /\/rest\//, /\/docs\//],
          headers: [/content-type:.*application\/json/i, /x-api-key/i],
          tech: [/graphql/i, /swagger/i, /openapi/i]
        },
        weight: 25
      },
      enterprise: {
        patterns: {
          endpoints: [/\/owa/, /\/ecp/, /\/exchange/, /\/autodiscover/, /\/rpc/, /\/mapi/],
          subdomains: [/mail\./, /outlook\./, /vpn\./, /sharepoint\./, /teams\./, /adfs\./, /sso\./, /portal\./],
          headers: [/x-owa-version/i, /x-feserver/i, /x-msenvoysid/i]
        },
        weight: 30
      },
      'cloud-native': {
        patterns: {
          headers: [/x-amz-cf-pop/i, /x-amz-cf-id/i, /x-amzn-trace-id/i, /x-amz-request-id/i],
          subdomains: [/s3\./, /cloudfront\./, /lambda\./, /api-gw\./],
          tech: [/aws/i, /gcp/i, /azure/i, /cloudflare/i, /lambda/i, /serverless/i]
        },
        weight: 25
      },
      'critical-infra': {
        patterns: {
          endpoints: [/\/otp/, /\/mfa/, /\/gateway/, /\/vpn/, /\/radius/, /\/tacacs/, /\/certificate/, /\/pki/],
          headers: [/x-content-type-options:.*nosniff/i, /x-permitted-cross-domain-policies/i],
          subdomains: [/vpn\./, /gateway\./, /secure\./, /auth\./, /sso\./, /mfa\./]
        },
        weight: 35
      }
    };

    // Matrices de priorité par type
    this.priorityMatrices = {
      wordpress: {
        phase3: { katanaDepth: 3, focus: ['wp-admin', 'wp-content', 'xmlrpc', 'wp-json', 'wp-includes', 'plugins', 'themes'] },
        phase4: { templates: ['wordpress', 'cve', 'wp-plugin', 'wp-theme'] },
        phase5: { cloudCheck: false, secretHunt: true, dbCheck: true }
      },
      ecommerce: {
        phase3: { katanaDepth: 3, focus: ['cart', 'checkout', 'payment', 'order', 'customer', 'product', 'review'] },
        phase4: { templates: ['payment', 'sqli', 'idor', 'auth-bypass', 'logic-flaws'] },
        phase5: { cloudCheck: false, secretHunt: true, dbCheck: true, fetchPaymentPages: true }
      },
      banking: {
        phase3: { katanaDepth: 2, focus: ['login', 'auth', 'token', 'session', '2fa', 'otp', 'transaction', 'account', 'transfer', 'balance', 'statement'] },
        phase4: { templates: ['auth-bypass', 'session-fixation', 'csrf', '2fa-bypass', 'idor', 'logic-flaws'] },
        phase5: { cloudCheck: false, secretHunt: true, dbCheck: false },
        phase6: { fetchDepth: 'deep', validateCredentials: true }
      },
      saas: {
        phase3: { katanaDepth: 2, focus: ['signup', 'register', 'subscription', 'billing', 'dashboard', 'api', 'webhook'] },
        phase4: { templates: ['auth-bypass', 'idor', 'logic-flaws', 'graphql', 'nosqli'] },
        phase5: { cloudCheck: true, secretHunt: true, dbCheck: true }
      },
      api: {
        phase3: { katanaDepth: 1, focus: ['api', 'graphql', 'swagger', 'openapi', 'rest', 'v1', 'v2'] },
        phase4: { templates: ['graphql', 'api', 'sqli', 'idor', 'auth-bypass'] },
        phase5: { cloudCheck: true, secretHunt: true, dbCheck: false },
        phase10: { fetchDepth: 'deep', validateCredentials: true }
      },
      enterprise: {
        phase3: { katanaDepth: 2, focus: ['owa', 'ecp', 'exchange', 'autodiscover', 'sharepoint', 'adfs', 'vpn', 'sso', 'rpc'] },
        phase4: { templates: ['ad', 'exchange', 'sharepoint', 'iis', 'windows'] },
        phase5: { cloudCheck: false, secretHunt: true, dbCheck: false, enableAD: true }
      },
      'cloud-native': {
        phase3: { katanaDepth: 2, focus: ['s3', 'cloudfront', 'lambda', 'api', 'serverless', 'function'] },
        phase4: { templates: ['misconfiguration', 'cloud', 's3', 'iam'] },
        phase5: { cloudCheck: true, secretHunt: true, dbCheck: false, cloudDeepScan: true }
      },
      'critical-infra': {
        phase3: { katanaDepth: 2, focus: ['otp', 'mfa', 'gateway', 'vpn', 'auth', 'sso'] },
        phase4: { templates: ['auth-bypass', '2fa-bypass', 'idor', 'misconfiguration'] },
        phase5: { cloudCheck: false, secretHunt: false, dbCheck: false }
      },
      generic: {
        phase3: { katanaDepth: 3, focus: [] },
        phase4: { templates: [] },
        phase5: { cloudCheck: true, secretHunt: true, dbCheck: true }
      }
    };
  }

  /**
   * Point d'entrée principal: profile la cible après Phase 2
   * @param {string} target - Domaine cible
   * @param {object} reconResults - Résultats Phase 1 (subdomaines)
   * @param {object} probeResults - Résultats Phase 2 (headers HTTP, tech, live)
   * @param {object} job - Contexte du job MassCrack
   */
  async profile(target, reconResults, probeResults, job) {
    const evidence = this._extractEvidence(target, reconResults, probeResults, job);
    const heuristicProfile = this._heuristicClassify(evidence);

    let llmEnriched = null;
    if (this.brain && heuristicProfile.confidence < 0.95) {
      llmEnriched = await this._llmEnrich(evidence, heuristicProfile);
    }

    return this._mergeProfiles(heuristicProfile, llmEnriched);
  }

  /**
   * Extraction des evidence depuis les résultats des phases
   */
  _extractEvidence(target, reconResults, probeResults, job) {
    const evidence = {
      target,
      subdomains: [],
      endpoints: [],
      headers: [],
      techStack: [],
      statusCodes: []
    };

    // Depuis job.workDir (lecture des fichiers)
    if (job && job.workDir) {
      evidence.subdomains = this._readLines(path.join(job.workDir, 'all_subs.txt'));
      evidence.endpoints = this._readLines(path.join(job.workDir, 'all_endpoints.txt'));
      evidence.headers = this._readLines(path.join(job.workDir, 'live_full.txt'));
    }

    // Depuis probeResults si fournis
    if (probeResults) {
      if (probeResults.liveFull && Array.isArray(probeResults.liveFull)) {
        evidence.headers.push(...probeResults.liveFull);
      }
    }

    // Extraire les status codes des headers
    for (const line of evidence.headers) {
      const m = line.match(/\[(\d{3})\]/);
      if (m) evidence.statusCodes.push(parseInt(m[1]));
    }

    // Extraire les technologies des headers httpx -td
    for (const line of evidence.headers) {
      const techMatch = line.match(/([a-zA-Z0-9]+(?:\/[0-9.]+)?(?:\.(?:js|py|rb|java|go))?)/g);
      if (techMatch) {
        for (const t of techMatch) {
          if (t.length > 2 && t.length < 30) {
            evidence.techStack.push(t);
          }
        }
      }
    }

    return evidence;
  }

  /**
   * Classification heuristique par scoring (sans LLM)
   */
  _heuristicClassify(evidence) {
    const scores = {};

    for (const [type, sig] of Object.entries(this.signatures)) {
      let score = 0;

      // Score basé sur les endpoints
      if (sig.patterns.endpoints && evidence.endpoints.length > 0) {
        for (const ep of evidence.endpoints.slice(0, 1000)) {
          for (const regex of sig.patterns.endpoints) {
            if (regex.test(ep)) score += sig.weight * 0.5;
          }
        }
      }

      // Score basé sur les subdomaines
      if (sig.patterns.subdomains && evidence.subdomains.length > 0) {
        for (const sub of evidence.subdomains.slice(0, 500)) {
          for (const regex of sig.patterns.subdomains) {
            if (regex.test(sub)) score += sig.weight * 0.8;
          }
        }
      }

      // Score basé sur les headers
      if (sig.patterns.headers && evidence.headers.length > 0) {
        for (const hdr of evidence.headers.slice(0, 200)) {
          for (const regex of sig.patterns.headers) {
            if (regex.test(hdr)) score += sig.weight;
          }
        }
      }

      // Score basé sur la tech stack
      if (sig.patterns.tech && evidence.techStack.length > 0) {
        for (const tech of evidence.techStack) {
          for (const regex of sig.patterns.tech) {
            if (regex.test(tech)) score += sig.weight * 1.2;
          }
        }
      }

      scores[type] = score;
    }

    // Normalisation et calcul de confiance
    const sorted = Object.entries(scores).sort((a, b) => b[1] - a[1]);
    const topType = sorted[0][0];
    const topScore = sorted[0][1];
    const totalScore = sorted.reduce((s, [, v]) => s + v, 0);
    const confidence = totalScore > 0 ? Math.min(topScore / Math.max(totalScore, 1), 0.95) : 0;

    const riskFactors = this._inferRiskFactors(topType, evidence);
    const suggestedChains = this._suggestChains(topType, evidence);

    return {
      type: topScore > 5 ? topType : this.fallbackType,
      confidence,
      typeScores: Object.fromEntries(sorted),
      riskFactors,
      suggestedChains,
      priorities: this.getPriorityMatrix(topType),
      evidence: {
        totalSubdomains: evidence.subdomains.length,
        totalEndpoints: evidence.endpoints.length,
        uniqueStatusCodes: [...new Set(evidence.statusCodes)],
        detectedTechs: [...new Set(evidence.techStack)].slice(0, 20)
      },
      timestamp: Date.now()
    };
  }

  /**
   * Enrichissement via LLM pour les cas ambigus
   */
  async _llmEnrich(evidence, heuristicProfile) {
    if (!this.brain) return null;

    // Si le scoring heuristique est déjà très confiant, pas besoin de LLM
    if (heuristicProfile.confidence > 0.85) return null;

    try {
      const result = await this._brainCall({
        type: 'target_classification',
        evidence: {
          target: evidence.target,
          subdomainCount: evidence.subdomains.length,
          endpointSamples: evidence.endpoints.slice(0, 30),
          techStack: [...new Set(evidence.techStack)].slice(0, 20),
          statusCodes: [...new Set(evidence.statusCodes)],
          headerSamples: evidence.headers.slice(0, 10),
          heuristicGuess: heuristicProfile.type,
          heuristicConfidence: heuristicProfile.confidence
        },
        mission: `You are a senior pentest architect. Classify this target's type based on recon evidence.

Return a JSON object with:
- type: one of [wordpress, ecommerce, banking, saas, api, enterprise, cloud-native, critical-infra]
- confidence: 0.0 to 1.0
- reasoning: short explanation
- riskFactors: array of business risks
- suggestedChains: array of attack chain suggestions`
      });

      if (result && result.type && this.signatures[result.type]) {
        return {
          type: result.type,
          confidence: Math.min(result.confidence || 0.5, 0.95),
          reasoning: result.reasoning || '',
          riskFactors: (result.riskFactors || []).slice(0, 5),
          suggestedChains: (result.suggestedChains || []).slice(0, 5)
        };
      }
    } catch {
      // Fallback silencieux à l'heuristique
    }
    return null;
  }

  /**
   * Fusion du profil heuristique + LLM
   */
  _mergeProfiles(heuristic, llm) {
    if (!llm) return heuristic;

    // Si LLM est confiant et différent de l'heuristique, faire une moyenne pondérée
    if (llm.confidence > 0.7 && llm.type !== heuristic.type) {
      return {
        type: llm.type,
        confidence: Math.round((heuristic.confidence * 0.3 + llm.confidence * 0.7) * 100) / 100,
        typeScores: heuristic.typeScores,
        riskFactors: [...new Set([...heuristic.riskFactors, ...llm.riskFactors])].slice(0, 5),
        suggestedChains: [...new Set([...llm.suggestedChains, ...heuristic.suggestedChains])].slice(0, 5),
        priorities: this.getPriorityMatrix(llm.type),
        evidence: heuristic.evidence,
        llmReasoning: llm.reasoning,
        timestamp: Date.now()
      };
    }

    // Sinon, garder l'heuristique avec mention LLM
    return {
      ...heuristic,
      llmConfirmed: llm.type === heuristic.type,
      llmReasoning: llm.reasoning || ''
    };
  }

  /**
   * Appel brain avec timeout + circuit breaker
   */
  async _brainCall(context) {
    if (!this.brain) return null;

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 10000);

    try {
      const result = await Promise.race([
        this.brain.think(context),
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error('brain timeout')), 10000)
        )
      ]);
      clearTimeout(timeoutId);

      if (result && typeof result === 'object') return result;
      if (typeof result === 'string') {
        try { return JSON.parse(result); } catch {}
      }
      return null;
    } catch {
      return null;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * Infère les facteurs de risque métier
   */
  _inferRiskFactors(type, evidence) {
    const factors = [];
    const endpoints = evidence.endpoints || [];
    const allUrls = [...endpoints];

    if (allUrls.some(u => /login|auth|signin/.test(u))) {
      factors.push('Authentication interface exposed');
    }
    if (allUrls.some(u => /admin|dashboard/.test(u))) {
      factors.push('Admin interface potentially exposed');
    }
    if (allUrls.some(u => /payment|checkout|cart/.test(u))) {
      factors.push('Payment/financial transaction handling');
    }
    if (allUrls.some(u => /api|graphql/.test(u))) {
      factors.push('API endpoints exposed');
    }
    if (allUrls.some(u => /\.git|\.env|config/.test(u))) {
      factors.push('Sensitive files potentially exposed');
    }
    if (evidence.statusCodes.some(c => c === 401 || c === 403)) {
      factors.push('Authentication/authorization controls detected');
    }

    // Facteurs spécifiques au type
    const typeFactors = {
      banking: ['Financial data at risk', 'Regulatory compliance (PCI-DSS, SOX)', 'Session management critical'],
      ecommerce: ['Customer PII exposure', 'Payment card data risk', 'Order manipulation potential'],
      saas: ['Multi-tenant data isolation risk', 'Subscription/billing integrity'],
      enterprise: ['AD compromise → lateral movement', 'Email/communication data at risk', 'Single sign-on critical'],
      'cloud-native': ['Cloud credential exposure', 'Service-to-service auth risk'],
      'critical-infra': ['Service availability risk', 'Authentication bypass → full access']
    };

    if (typeFactors[type]) {
      factors.push(...typeFactors[type]);
    }

    return factors.slice(0, 5);
  }

  /**
   * Suggère des chaînes d'attaque selon le type
   */
  _suggestChains(type, evidence) {
    const chains = {
      wordpress: ['sqli_to_auth_bypass', 'xss_to_session_hijack', 'weak_cred_to_admin'],
      ecommerce: ['sqli_to_data_exfil', 'idor_to_data_exfil', 'sqli_to_admin_panel'],
      banking: ['idor_to_data_exfil', 'sqli_to_data_exfil', 'xss_to_session_hijack', 'weak_cred_to_admin'],
      saas: ['sqli_to_auth_bypass', 'sqli_to_data_exfil', 'idor_to_data_exfil'],
      api: ['sqli_to_data_exfil', 'ssrf_to_cloud_meta', 'deser_to_rce'],
      enterprise: ['weak_cred_to_admin', 'lfi_to_data_exfil', 'sqli_to_admin_panel'],
      'cloud-native': ['ssrf_to_cloud_meta', 'open_bucket_to_creds'],
      'critical-infra': ['weak_cred_to_admin', 'lfi_to_data_exfil']
    };

    const targetChains = chains[type] || ['sqli_to_data_exfil', 'weak_cred_to_admin'];

    // Si evidence de vulns détectée, ajouter les chaînes appropriées
    if (evidence.statusCodes.some(c => c >= 500)) {
      targetChains.push('lfi_to_rce');
    }

    return targetChains;
  }

  /**
   * Retourne la matrice de priorité pour un type donné
   */
  getPriorityMatrix(type) {
    return this.priorityMatrices[type] || this.priorityMatrices.generic;
  }

  /**
   * Lecture de fichier ligne par ligne
   */
  _readLines(filePath) {
    try {
      if (!fs.existsSync(filePath)) return [];
      const data = fs.readFileSync(filePath, 'utf8');
      return data.split('\n').filter(l => l.trim()).map(l => l.trim());
    } catch {
      return [];
    }
  }

  /**
   * Export JSON du profil
   */
  toJSON(profile) {
    if (!profile) return null;
    return {
      type: profile.type,
      confidence: profile.confidence,
      typeScores: profile.typeScores,
      riskFactors: profile.riskFactors.slice(0, 5),
      suggestedChains: profile.suggestedChains.slice(0, 5),
      priorities: profile.priorities,
      evidence: profile.evidence,
      timestamp: profile.timestamp
    };
  }
}

module.exports = TargetProfiler;