#!/usr/bin/env node
/**
 * Intel Amplifier v2 - Target Profiling & Learning System
 *
 * Construit un profil détaillé de la cible, apprend des résultats,
 * adapte les stratégies en fonction des patterns de succès/échec.
 *
 * Features:
 * - Tech stack fingerprinting multi-source
 * - Attack surface mapping
 * - Apprentissage par renforcement (quelles attaques marchent)
 * - Recommandation de vecteurs d'attaque optimaux
 * - Correlation entre vulnérabilités
 * - Scoring de surface d'attaque
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class IntelAmplifier {
  constructor(config = {}) {
    this.config = {
      profileDir: config.profileDir || './intel/profiles',
      signatureFile: config.signatureFile || './intel/signatures.json',
      learningRate: config.learningRate || 0.3,
      profileTTL: config.profileTTL || 86400000, // 24h
      ...config
    };

    // Profils de cibles
    this.profiles = new Map();

    // Base de connaissances
    this.knowledge = {
      techSignatures: this.loadSignatures(),
      attackPatterns: [],
      vulnerabilityCorrelations: [],
      successRates: new Map(),
      wafBypassHistory: []
    };

    // Apprentissage
    this.learningState = {
      totalActions: 0,
      successfulActions: 0,
      phaseEffectiveness: {},
      toolEffectiveness: {},
      lastLearningUpdate: Date.now()
    };

    // Cache d'analyse
    this.analysisCache = new Map();
    this.cacheTTL = 300000; // 5 min

    this.ensureDirectories();
  }

  /**
   * Crée les répertoires nécessaires
   */
  ensureDirectories() {
    const dirs = [
      this.config.profileDir,
      path.dirname(this.config.signatureFile),
      './intel'
    ];
    for (const dir of dirs) {
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }
  }

  /**
   * Charge les signatures de technologies
   */
  loadSignatures() {
    if (fs.existsSync(this.config.signatureFile)) {
      try {
        return JSON.parse(fs.readFileSync(this.config.signatureFile, 'utf8'));
      } catch {}
    }

    // Signatures built-in complètes
    return {
      // Serveurs
      server: {
        'nginx': { patterns: [/nginx/i], headers: ['server'] },
        'apache': { patterns: [/apache/i], headers: ['server'] },
        'iis': { patterns: [/iis/i, /asp\.net/i], headers: ['server', 'x-powered-by'] },
        'tomcat': { patterns: [/tomcat/i, /apache-coyote/i], headers: ['server'] },
        'caddy': { patterns: [/caddy/i], headers: ['server'] },
        'openresty': { patterns: [/openresty/i], headers: ['server'] },
        'lighttpd': { patterns: [/lighttpd/i], headers: ['server'] },
        'gunicorn': { patterns: [/gunicorn/i], headers: ['server'] },
        'uwsgi': { patterns: [/uwsgi/i], headers: ['server'] },
        'node.js': { patterns: [/node\.js|nodejs/i], headers: ['x-powered-by'] },
        'express': { patterns: [/express/i], headers: ['x-powered-by'] },
        'fastify': { patterns: [/fastify/i], headers: ['x-powered-by'] },
        'Kestrel': { patterns: [/kestrel/i], headers: ['server'] },
      },

      // CMS
      cms: {
        'WordPress': { patterns: [/wp-content|wp-admin|wp-includes|wordpress/i], cookies: ['wordpress_', 'wp-settings'], headers: ['x-pingback'] },
        'Drupal': { patterns: [/drupal/i, /sites\/default/i], cookies: ['Drupal'], headers: ['x-drupal'] },
        'Joomla': { patterns: [/joomla/i, /com_content/i], cookies: ['joomla'], headers: [] },
        'Magento': { patterns: [/magento/i, /skin\/frontend/i], cookies: ['mage-'], headers: [] },
        'Shopify': { patterns: [/shopify/i, /myshopify\.com/i], cookies: ['_shopify_'], headers: ['x-shopify'] },
        'Wix': { patterns: [/wix\.com/i, /static\.wixstatic/i], cookies: ['wix'], headers: ['x-wix'] },
        'Squarespace': { patterns: [/squarespace/i, /static1\.squarespace/i], headers: [] },
        'PrestaShop': { patterns: [/prestashop/i], cookies: ['PrestaShop'] },
        'Ghost': { patterns: [/ghost/i], headers: ['x-ghost-version'] },
        'TYPO3': { patterns: [/typo3/i], cookies: ['fe_typo_user'] },
      },

      // Frameworks
      framework: {
        'Laravel': { patterns: [/laravel/i, /livewire/i], cookies: ['laravel_session', 'XSRF-TOKEN'], headers: [] },
        'Django': { patterns: [/django/i, /csrfmiddlewaretoken/i], cookies: ['csrftoken', 'sessionid'], headers: [] },
        'Ruby on Rails': { patterns: [/rails/i, /ruby on rails/i], cookies: ['_session_id'], headers: ['x-request-id'] },
        'Spring': { patterns: [/spring/i, /javax\.faces/i], cookies: ['JSESSIONID'], headers: [] },
        'Flask': { patterns: [/flask/i, /werkzeug/i], cookies: ['session'], headers: [] },
        'FastAPI': { patterns: [/fastapi/i, /uvicorn/i], headers: [] },
        'Symfony': { patterns: [/symfony/i], cookies: ['symfony'] },
        'Rails API': { patterns: [/rails-api/i], headers: [] },
        'Next.js': { patterns: [/__next|next\.js/i, /_next\/static/i], headers: ['x-nextjs'] },
        'Nuxt.js': { patterns: [/__nuxt/i, /_nuxt/i], headers: [] },
        'Gatsby': { patterns: [/gatsby/i], headers: [] },
        'Vue.js': { patterns: [/vue\.js/i, /vuejs/i, /__vue__/i], headers: [] },
        'React': { patterns: [/react/i, /reactjs/i], headers: [] },
        'Angular': { patterns: [/angular/i, /ng-app/i, /ng-bind/i], cookies: [], headers: [] },
        'jQuery': { patterns: [/jquery/i, /\$\.\(/i], headers: [] },
        'Bootstrap': { patterns: [/bootstrap/i], headers: [] },
        'Tailwind CSS': { patterns: [/tailwind/i], headers: [] },
      },

      // Technologies
      tech: {
        'PHP': { patterns: [/php/i], headers: ['x-powered-by'], cookies: ['PHPSESSID'] },
        'Java': { patterns: [/java/i], cookies: ['JSESSIONID'], headers: ['x-powered-by'] },
        'Python': { patterns: [/python/i, /wsgi/i], headers: ['x-powered-by'] },
        'Ruby': { patterns: [/ruby/i, /passenger/i], headers: ['x-powered-by'] },
        'Go': { patterns: [/go-http-client|gin|fiber|echo/i], headers: [] },
        '.NET': { patterns: [/\.net/i, /iis/i], headers: ['x-aspnet-version', 'x-aspnetmvc-version'] },
        'Perl': { patterns: [/perl/i], headers: ['x-powered-by'] },
        'GraphQL': { patterns: [/graphql/i, /__typename/i, /__schema/i], headers: [] },
        'REST': { patterns: [/rest/i, /api/i], headers: [] },
        'WebSocket': { patterns: [/websocket/i, /socket\.io/i], headers: ['upgrade'] },
        'gRPC': { patterns: [/grpc/i], headers: ['content-type'] },
        'OAuth': { patterns: [/oauth/i], headers: [] },
        'JWT': { patterns: [/jwt/i, /json web token/i], headers: [] },
      },

      // Base de données
      database: {
        'MySQL': { patterns: [/mysql/i, /maria/i], errorPatterns: ['mysql_fetch', 'mysql_query', 'Table '] },
        'PostgreSQL': { patterns: [/postgresql/i, /pgsql/i], errorPatterns: ['pg_connect', 'psql', 'PGError'] },
        'MongoDB': { patterns: [/mongodb/i, /mongo/i], errorPatterns: ['MongoError', 'mongodb'] },
        'MSSQL': { patterns: [/mssql/i, /sql server/i], errorPatterns: ['SQLSTATE', 'Microsoft OLE DB'] },
        'SQLite': { patterns: [/sqlite/i], errorPatterns: ['sqlite_'] },
        'Oracle': { patterns: [/oracle/i], errorPatterns: ['ORA-', 'Oracle'] },
        'Redis': { patterns: [/redis/i], cookies: [], errorPatterns: ['redis'] },
        'Elasticsearch': { patterns: [/elastic/i], errorPatterns: ['elasticsearch'] },
      },

      // CDN/WAF
      security: {
        'Cloudflare': { patterns: [/cloudflare/i], headers: ['cf-ray', 'cf-cache-status'], cookies: ['__cfduid'] },
        'Akamai': { patterns: [/akamai/i], headers: ['x-akamai'] },
        'AWS WAF': { patterns: [/awselb/i, /x-amzn/i], headers: ['x-amzn-requestid'] },
        'CloudFront': { patterns: [/cloudfront/i], headers: ['x-amz-cf-id'] },
        'Fastly': { patterns: [/fastly/i], headers: ['x-fastly-request-id'] },
        'Imperva': { patterns: [/incapsula|imperva/i], cookies: ['incap_ses'] },
        'Sucuri': { patterns: [/sucuri|cloudproxy/i], headers: ['x-sucuri-id'] },
        'Varnish': { patterns: [/varnish/i], headers: ['x-varnish', 'via'] },
        'ModSecurity': { patterns: [/mod_security|modsecurity|owasp/i] },
        'F5 BIG-IP': { patterns: [/bigip/i], headers: ['x-iinfo'] },
      },

      // Cloud
      cloud: {
        'AWS': { patterns: [/aws|amazon/i, /s3\.amazon|ec2\.amazon/i], headers: ['x-amz-'] },
        'GCP': { patterns: [/gcp|google cloud/i, /compute\.google/i], headers: ['x-cloud-trace-context'] },
        'Azure': { patterns: [/azure/i, /windows\.net/i], headers: ['x-ms-'] },
        'Heroku': { patterns: [/heroku/i], headers: ['via'] },
        'DigitalOcean': { patterns: [/digitalocean/i], headers: [] },
        'OVH': { patterns: [/ovh/i], headers: [] },
        'Linode': { patterns: [/linode/i], headers: [] },
        'Vercel': { patterns: [/vercel/i], headers: ['x-vercel'] },
        'Netlify': { patterns: [/netlify/i], headers: ['x-nf-request-id'] },
      },

      // Reverse Proxy
      proxy: {
        'Nginx': { patterns: [/nginx/i], headers: ['server'] },
        'HAProxy': { patterns: [/haproxy/i], headers: [] },
        'Traefik': { patterns: [/traefik/i], headers: [] },
        'Envoy': { patterns: [/envoy/i], headers: [] },
        'Caddy': { patterns: [/caddy/i], headers: ['server'] },
        'Apache': { patterns: [/apache/i], headers: ['server'] },
      }
    };
  }

  /**
   * Analyse complète d'une cible à partir de toutes les données disponibles
   */
  async analyze(domain, data = {}) {
    const cacheKey = `${domain}_${Date.now()}`;
    let profile = this.profiles.get(domain);

    // Création d'un nouveau profil si nécessaire
    if (!profile || this.isProfileStale(profile)) {
      profile = this.createProfile(domain);
    }

    // Analyse des en-têtes HTTP
    if (data.headers) {
      this.analyzeHeaders(profile, data.headers);
    }

    // Analyse du corps HTML
    if (data.body) {
      this.analyzeBody(profile, data.body);
    }

    // Analyse des cookies
    if (data.cookies) {
      this.analyzeCookies(profile, data.cookies);
    }

    // Analyse des erreurs
    if (data.errors) {
      this.analyzeErrors(profile, data.errors);
    }

    // Analyse des scripts
    if (data.scripts) {
      this.analyzeScripts(profile, data.scripts);
    }

    // Analyse des endpoints
    if (data.endpoints) {
      this.analyzeEndpoints(profile, data.endpoints);
    }

    // Scoring de la surface d'attaque
    profile.attackScore = this.scoreAttackSurface(profile);

    // Génération de recommandations
    profile.recommendations = this.generateRecommendations(profile);

    // Sauvegarde
    profile.lastAnalyzed = Date.now();
    profile.analysisCount = (profile.analysisCount || 0) + 1;
    this.profiles.set(domain, profile);
    this.saveProfile(domain, profile);

    return profile;
  }

  /**
   * Crée un profil vide
   */
  createProfile(domain) {
    return {
      domain,
      firstSeen: Date.now(),
      lastAnalyzed: Date.now(),
      analysisCount: 0,
      attackScore: 0,

      // Détections
      technologies: {
        server: [],
        cms: [],
        framework: [],
        tech: [],
        database: [],
        security: [],
        cloud: [],
        proxy: []
      },
      confidence: {},

      // Surface d'attaque
      attackSurface: {
        endpoints: [],
        parameters: [],
        authentication: null,
        fileUpload: false,
        apiEndpoints: [],
        adminPanels: [],
        debugEnabled: false,
        directoryListing: false,
        errorDisclosure: false,
        corsMisconfigured: false
      },

      // WAF
      waf: {
        detected: false,
        type: null,
        bypassTechniques: [],
        bypassHistory: []
      },

      // SSL
      ssl: {
        enabled: false,
        issuer: null,
        validFrom: null,
        validTo: null,
        weakCiphers: false
      },

      // Performance
      performance: {
        avgResponseTime: 0,
        samples: 0,
        statusCodes: {}
      },

      // Recommandations
      recommendations: {
        attackVectors: [],
        priorityTargets: [],
        techniquesToAvoid: [],
        wafStrategies: []
      },

      // Métriques d'apprentissage
      learning: {
        attemptedAttacks: [],
        successfulAttacks: [],
        failedTechniques: [],
        successRateByType: {}
      }
    };
  }

  /**
   * Analyse des en-têtes HTTP
   */
  analyzeHeaders(profile, headers) {
    for (const [key, value] of Object.entries(headers)) {
      const lowerKey = key.toLowerCase();
      const lowerValue = String(value).toLowerCase();

      // Parcourir les signatures
      for (const [category, sigs] of Object.entries(this.knowledge.techSignatures)) {
        for (const [tech, sig] of Object.entries(sigs)) {
          // Vérifier les en-têtes
          for (const headerName of (sig.headers || [])) {
            if (lowerKey === headerName) {
              const match = sig.patterns.some(p => p.test(lowerValue));
              if (match) {
                this.addTechnology(profile, category, tech, 0.8);
              }
            }
          }

          // Vérifier les cookies
          if (sig.cookies && lowerKey === 'set-cookie') {
            for (const cookie of sig.cookies) {
              if (lowerValue.startsWith(cookie.toLowerCase())) {
                this.addTechnology(profile, category, tech, 0.9);
              }
            }
          }
        }
      }

      // En-têtes de sécurité
      if (lowerKey === 'strict-transport-security') profile.ssl.hstsEnabled = true;
      if (lowerKey === 'x-content-type-options') profile.attackSurface.securityHeaders = profile.attackSurface.securityHeaders || {};
      if (lowerKey === 'x-frame-options') profile.attackSurface.securityHeaders = profile.attackSurface.securityHeaders || {};
      if (lowerKey === 'content-security-policy') profile.attackSurface.cspEnabled = true;
      if (lowerKey === 'access-control-allow-origin') {
        if (String(value).trim() === '*') profile.attackSurface.corsMisconfigured = true;
      }
    }
  }

  /**
   * Analyse du corps HTML
   */
  analyzeBody(profile, body) {
    const lowerBody = String(body).toLowerCase();

    // Parcourir les signatures
    for (const [category, sigs] of Object.entries(this.knowledge.techSignatures)) {
      for (const [tech, sig] of Object.entries(sigs)) {
        for (const pattern of (sig.patterns || [])) {
          if (pattern.test(lowerBody)) {
            this.addTechnology(profile, category, tech, 0.7);
          }
        }
      }
    }

    // Détection de patterns de sécurité
    if (/admin|dashboard|wp-admin/.test(lowerBody)) {
      profile.attackSurface.adminPanels.push(body.match(/href=["']([^"']*admin[^"']*)["']/i)?.[1] || '/admin');
    }
    if (/debug|test|phpinfo/.test(lowerBody)) profile.attackSurface.debugEnabled = true;
    if (/upload|file|dropzone|drag/.test(lowerBody)) profile.attackSurface.fileUpload = true;
    if (/api\/v\d/.test(lowerBody)) profile.attackSurface.apiEndpoints.push('(detected in page)');

    // Extraction de formulaires
    const formMatches = body.match(/<form[^>]*action=["']([^"']*)["'][^>]*>/gi);
    if (formMatches) {
      profile.attackSurface.endpoints.push(...formMatches.map(f => f.match(/action=["']([^"']*)["']/)?.[1]).filter(Boolean));
    }

    // Détection de paramètres dans les URLs
    const paramMatches = body.match(/\?\w+=/g);
    if (paramMatches) {
      const params = [...new Set(paramMatches.map(m => m.replace('?', '').replace('=', '')))];
      profile.attackSurface.parameters.push(...params);
    }
  }

  /**
   * Analyse des cookies
   */
  analyzeCookies(profile, cookies) {
    for (const cookie of (Array.isArray(cookies) ? cookies : [cookies])) {
      const lower = String(cookie).toLowerCase();

      if (lower.startsWith('sessionid') || lower.startsWith('session_id') || lower.startsWith('connect.sid')) {
        profile.attackSurface.authentication = 'session_based';
      }
      if (lower.includes('token') || lower.includes('jwt')) {
        profile.attackSurface.authentication = 'token_based';
      }
      if (lower.startsWith('remember_') || lower.startsWith('remember-me')) {
        profile.attackSurface.authentication = 'remember_me';
      }

      // Vérifier secure/httponly
      if (!cookie.includes('Secure') && !cookie.includes('secure')) {
        profile.attackSurface.cookieSecureMissing = true;
      }
      if (!cookie.includes('HttpOnly') && !cookie.includes('httponly')) {
        profile.attackSurface.cookieHttpOnlyMissing = true;
      }
    }
  }

  /**
   * Analyse des messages d'erreur
   */
  analyzeErrors(profile, errors) {
    const errorStr = String(errors).toLowerCase();

    const dbPatterns = {
      'mysql': /mysql_fetch|mysql_query|table .* doesn't exist|unknown column/i,
      'postgresql': /pg_connect|psql|pg_error|duplicate key value|invalid input syntax/i,
      'mssql': /sqlstate|microsoft ole db|driver.*sql server|line \d+/i,
      'oracle': /ora-\d{5}|pl\/sql|oracle.*error/i,
      'mongodb': /mongoerror|mongodb.*error|cast to objectid failed/i,
      'sqlite': /sqlite_error|unable to open database|sqllogicerror/i
    };

    for (const [db, pattern] of Object.entries(dbPatterns)) {
      if (pattern.test(errorStr)) {
        this.addTechnology(profile, 'database', db, 0.9);
      }
    }

    // Debug info disclosure
    if (/stack trace|debug|error_reporting|display_errors|in <b>/i.test(errorStr)) {
      profile.attackSurface.errorDisclosure = true;
    }
  }

  /**
   * Analyse des scripts chargés
   */
  analyzeScripts(profile, scripts) {
    const scriptStr = String(scripts).toLowerCase();

    const patterns = {
      'jQuery': /jquery/i,
      'React': /react/i,
      'Vue.js': /vue/i,
      'Angular': /angular/i,
      'Bootstrap': /bootstrap/i,
      'Tailwind': /tailwind/i,
      'Alpine.js': /alpine/i,
      'HTMX': /htmx/i,
      'Turbo': /turbo/i,
      'Stimulus': /stimulus/i,
      'Chart.js': /chart/i,
      'D3.js': /d3/i,
      'Moment.js': /moment/i,
      'Lodash': /lodash/i,
      'Axios': /axios/i,
      'Socket.IO': /socket\.io/i,
      'GSAP': /gsap/i,
      'Three.js': /three/i,
    };

    for (const [lib, pattern] of Object.entries(patterns)) {
      if (pattern.test(scriptStr)) {
        this.addTechnology(profile, 'tech', lib, 0.8);
      }
    }
  }

  /**
   * Analyse des endpoints
   */
  analyzeEndpoints(profile, endpoints) {
    for (const ep of endpoints) {
      if (ep.includes('/api/') || ep.includes('/v1/') || ep.includes('/v2/') || ep.includes('/v3/')) {
        profile.attackSurface.apiEndpoints.push(ep);
      }
      if (ep.includes('/admin') || ep.includes('/dashboard') || ep.includes('/manage')) {
        profile.attackSurface.adminPanels.push(ep);
      }
      if (ep.includes('?') && ep.includes('=')) {
        const params = ep.split('?')[1].split('&').map(p => p.split('=')[0]);
        profile.attackSurface.parameters.push(...params);
      }

      // GraphQL
      if (ep.includes('/graphql') || ep.includes('/gql')) {
        this.addTechnology(profile, 'tech', 'GraphQL', 0.9);
      }
    }

    // Deduplication
    profile.attackSurface.endpoints = [...new Set(profile.attackSurface.endpoints)];
    profile.attackSurface.parameters = [...new Set(profile.attackSurface.parameters)];
    profile.attackSurface.apiEndpoints = [...new Set(profile.attackSurface.apiEndpoints)];
    profile.attackSurface.adminPanels = [...new Set(profile.attackSurface.adminPanels)];
  }

  /**
   * Ajout d'une technologie au profil
   */
  addTechnology(profile, category, tech, confidence) {
    if (!profile.technologies[category]) profile.technologies[category] = [];

    const existing = profile.technologies[category].find(t => t.name === tech);
    if (existing) {
      existing.confidence = Math.min(1.0, existing.confidence + 0.1);
      existing.lastDetected = Date.now();
    } else {
      profile.technologies[category].push({
        name: tech,
        confidence,
        firstDetected: Date.now(),
        lastDetected: Date.now()
      });
    }

    // Mettre à jour la confiance globale
    const key = `${category}:${tech}`;
    profile.confidence[key] = Math.min(1.0, (profile.confidence[key] || 0) + confidence * 0.3);
  }

  /**
   * Scoring de la surface d'attaque
   */
  scoreAttackSurface(profile) {
    let score = 0;
    const surface = profile.attackSurface;

    // Technologies (plus de technologies = plus de surface)
    const totalTechs = Object.values(profile.technologies).reduce((sum, arr) => sum + arr.length, 0);
    score += Math.min(totalTechs * 5, 30);

    // Endpoints
    score += Math.min((surface.endpoints?.length || 0) * 2, 15);
    score += Math.min((surface.apiEndpoints?.length || 0) * 3, 15);

    // Paramètres
    score += Math.min((surface.parameters?.length || 0) * 1, 10);

    // Facteurs de risque
    if (surface.fileUpload) score += 10;
    if (surface.debugEnabled) score += 8;
    if (surface.errorDisclosure) score += 8;
    if (surface.directoryListing) score += 6;
    if (surface.corsMisconfigured) score += 6;
    if (surface.cookieSecureMissing) score += 4;
    if (surface.cookieHttpOnlyMissing) score += 3;
    if (!surface.cspEnabled) score += 3;

    // Admin panels
    score += Math.min((surface.adminPanels?.length || 0) * 5, 15);

    // WAF réduit le score
    if (profile.waf.detected) score = Math.floor(score * 0.7);

    return Math.min(score, 100);
  }

  /**
   * Génération de recommandations d'attaque
   */
  generateRecommendations(profile) {
    const recs = {
      attackVectors: [],
      priorityTargets: [],
      techniquesToAvoid: [],
      wafStrategies: []
    };

    const techs = profile.technologies;

    // Recommandations basées sur la tech stack
    if (techs.cms.some(t => t.name === 'WordPress')) {
      recs.attackVectors.push(
        { vector: 'WordPress core vuln scan', tools: ['nuclei', 'wpscan'], priority: 9 },
        { vector: 'WordPress plugin vuln scan', tools: ['nuclei'], priority: 8 },
        { vector: 'XML-RPC brute force', tools: ['hydra'], priority: 6 },
        { vector: 'wp-config.php disclosure', tools: ['ffuf'], priority: 7 }
      );
    }

    if (techs.database.some(t => t.name === 'MySQL' || t.name === 'MSSQL') || profile.attackSurface.errorDisclosure) {
      recs.attackVectors.push(
        { vector: 'SQL injection scan', tools: ['sqlmap', 'ghauri'], priority: 10 },
        { vector: 'Error-based SQLi', tools: ['sqlmap'], priority: 9 },
        { vector: 'Blind SQLi timing', tools: ['sqlmap', 'ghauri'], priority: 8 }
      );
    }

    if (techs.tech.some(t => t.name === 'GraphQL')) {
      recs.attackVectors.push(
        { vector: 'GraphQL introspection', tools: ['graphql'], priority: 9 },
        { vector: 'GraphQL batching attack', tools: ['custom'], priority: 7 },
        { vector: 'GraphQL injection', tools: ['custom'], priority: 8 }
      );
    }

    if (techs.framework.some(t => ['Laravel', 'Django', 'Ruby on Rails', 'Spring'].includes(t.name))) {
      recs.attackVectors.push(
        { vector: 'Debug mode RCE', tools: ['nuclei'], priority: 8 },
        { vector: 'Mass assignment', tools: ['custom'], priority: 7 },
        { vector: 'Known CVE scan', tools: ['nuclei'], priority: 9 }
      );
    }

    if (techs.tech.some(t => ['jQuery', 'Angular', 'Vue.js'].includes(t.name))) {
      recs.attackVectors.push(
        { vector: 'XSS via DOM manipulation', tools: ['xss-hunter', 'dalfox'], priority: 7 },
        { vector: 'Client-side template injection', tools: ['custom'], priority: 6 }
      );
    }

    // Endpoints API
    if (profile.attackSurface.apiEndpoints.length > 0) {
      recs.attackVectors.push(
        { vector: 'API endpoint fuzzing', tools: ['ffuf'], priority: 9 },
        { vector: 'API auth bypass', tools: ['custom'], priority: 8 },
        { vector: 'API rate limit testing', tools: ['custom'], priority: 6 }
      );
    }

    // File upload
    if (profile.attackSurface.fileUpload) {
      recs.attackVectors.push(
        { vector: 'File upload RCE', tools: ['custom'], priority: 9 },
        { vector: 'File upload path traversal', tools: ['custom'], priority: 8 }
      );
    }

    // Admin panels
    if (profile.attackSurface.adminPanels.length > 0) {
      recs.attackVectors.push(
        { vector: 'Admin panel brute force', tools: ['hydra', 'ffuf'], priority: 8 },
        { vector: 'Default credentials test', tools: ['custom'], priority: 7 }
      );
    }

    // WAF strategies
    if (profile.waf.detected && profile.waf.type) {
      const bypasses = this.getWAFBypassStrategies(profile.waf.type);
      recs.wafStrategies = bypasses;
    }

    // Trier par priorité
    recs.attackVectors.sort((a, b) => b.priority - a.priority);
    recs.priorityTargets = recs.attackVectors.slice(0, 5);

    return recs;
  }

  /**
   * Stratégies de bypass WAF
   */
  getWAFBypassStrategies(wafType) {
    const strategies = {
      'Cloudflare': [
        { technique: 'HTTP/2 multiplexing', effectiveness: 0.8 },
        { technique: 'Path normalization bypass', effectiveness: 0.7 },
        { technique: 'Origin IP discovery via DNS history', effectiveness: 0.9 },
        { technique: 'Chunked transfer encoding', effectiveness: 0.6 },
        { technique: 'Header ordering manipulation', effectiveness: 0.5 }
      ],
      'AWS WAF': [
        { technique: 'Parameter pollution', effectiveness: 0.7 },
        { technique: 'Unicode normalization', effectiveness: 0.6 },
        { technique: 'Path traversal encoding', effectiveness: 0.5 },
        { technique: 'Content-Type manipulation', effectiveness: 0.4 }
      ],
      'ModSecurity': [
        { technique: 'Request smuggling', effectiveness: 0.7 },
        { technique: 'Content-Type mutation', effectiveness: 0.6 },
        { technique: 'Chunked encoding + comment injection', effectiveness: 0.8 },
        { technique: 'Null byte injection', effectiveness: 0.7 },
        { technique: 'Protocol version downgrade', effectiveness: 0.5 }
      ],
      'F5 BIG-IP': [
        { technique: 'Path normalization', effectiveness: 0.7 },
        { technique: 'Unicode encoding attack', effectiveness: 0.6 },
        { technique: 'HTTP method override', effectiveness: 0.5 }
      ],
      'Imperva': [
        { technique: 'Method override via X-HTTP-Method', effectiveness: 0.7 },
        { technique: 'Path fragmentation', effectiveness: 0.6 },
        { technique: 'SSL protocol downgrade', effectiveness: 0.5 }
      ]
    };

    for (const [name, techs] of Object.entries(strategies)) {
      if (wafType.includes(name)) return techs;
    }

    return [
      { technique: 'Request rate reduction', effectiveness: 0.5 },
      { technique: 'User-agent rotation', effectiveness: 0.4 },
      { technique: 'Payload encoding chains', effectiveness: 0.6 },
      { technique: 'Proxy rotation', effectiveness: 0.5 }
    ];
  }

  /**
   * Vérifie si le profil est périmé
   */
  isProfileStale(profile) {
    return Date.now() - (profile.lastAnalyzed || 0) > this.config.profileTTL;
  }

  /**
   * Sauvegarde du profil
   */
  saveProfile(domain, profile) {
    try {
      const filePath = path.join(this.config.profileDir, `${this.sanitizeDomain(domain)}.json`);
      fs.writeFileSync(filePath, JSON.stringify(profile, null, 2));
    } catch (e) {
      // Silently fail - profiles are non-critical
    }
  }

  /**
   * Charge un profil depuis le disque
   */
  loadProfile(domain) {
    try {
      const filePath = path.join(this.config.profileDir, `${this.sanitizeDomain(domain)}.json`);
      if (fs.existsSync(filePath)) {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
      }
    } catch {}
    return null;
  }

  /**
   * Apprentissage: enregistre le résultat d'une attaque
   */
  recordAttackResult(domain, attackType, tool, success, details = {}) {
    this.learningState.totalActions++;
    if (success) this.learningState.successfulActions++;

    // Par phase
    if (!this.learningState.phaseEffectiveness[attackType]) {
      this.learningState.phaseEffectiveness[attackType] = { attempts: 0, successes: 0 };
    }
    this.learningState.phaseEffectiveness[attackType].attempts++;
    if (success) this.learningState.phaseEffectiveness[attackType].successes++;

    // Par outil
    if (!this.learningState.toolEffectiveness[tool]) {
      this.learningState.toolEffectiveness[tool] = { attempts: 0, successes: 0, lastUsed: 0 };
    }
    this.learningState.toolEffectiveness[tool].attempts++;
    if (success) this.learningState.toolEffectiveness[tool].successes++;
    this.learningState.toolEffectiveness[tool].lastUsed = Date.now();

    // Mise à jour du profil
    const profile = this.profiles.get(domain);
    if (profile) {
      profile.learning.attemptedAttacks.push({ type: attackType, tool, timestamp: Date.now() });
      if (success) {
        profile.learning.successfulAttacks.push({ type: attackType, tool, details, timestamp: Date.now() });
      } else {
        profile.learning.failedTechniques.push({ type: attackType, tool, timestamp: Date.now() });
      }

      // Calculer le taux de succès par type
      const typeKey = `${attackType}:${tool}`;
      if (!profile.learning.successRateByType[typeKey]) {
        profile.learning.successRateByType[typeKey] = { attempts: 0, successes: 0 };
      }
      profile.learning.successRateByType[typeKey].attempts++;
      if (success) profile.learning.successRateByType[typeKey].successes++;

      this.saveProfile(domain, profile);
    }
  }

  /**
   * Récupère les meilleurs vecteurs d'attaque pour une cible
   */
  getBestAttackVectors(domain, maxResults = 5) {
    const profile = this.profiles.get(domain);
    if (!profile) return [];

    const vectors = profile.recommendations?.attackVectors || [];
    const learning = profile.learning;

    // Pondération par apprentissage
    const scored = vectors.map(v => {
      const typeKey = `${v.vector}:${v.tools[0]}`;
      const learned = learning.successRateByType[typeKey];

      let score = v.priority;
      if (learned) {
        const rate = learned.successes / Math.max(learned.attempts, 1);
        score += rate * 5; // Bonus pour techniques qui marchent
      }

      // Malus pour techniques qui ont déjà échoué
      const failedCount = learning.failedTechniques.filter(f => f.type === v.vector).length;
      score -= failedCount * 2;

      return { ...v, score: Math.max(0, score) };
    });

    return scored.sort((a, b) => b.score - a.score).slice(0, maxResults);
  }

  /**
   * Obtention du profil complet pour affichage
   */
  getProfile(domain) {
    return this.profiles.get(domain) || this.loadProfile(domain) || null;
  }

  /**
   * Résumé rapide des profils
   */
  getProfilesSummary() {
    const summaries = [];
    for (const [domain, profile] of this.profiles) {
      summaries.push({
        domain,
        score: profile.attackScore,
        techs: Object.entries(profile.technologies).flatMap(([cat, techs]) =>
          techs.map(t => `${cat}:${t.name}`)
        ).slice(0, 10),
        waf: profile.waf.detected ? profile.waf.type : null,
        lastAnalyzed: profile.lastAnalyzed
      });
    }
    return summaries;
  }

  /**
   * Effacement du profil
   */
  clearProfile(domain) {
    this.profiles.delete(domain);
    try {
      const filePath = path.join(this.config.profileDir, `${this.sanitizeDomain(domain)}.json`);
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    } catch {}
  }

  /**
   * Sanitize le nom de domaine pour nom de fichier
   */
  sanitizeDomain(domain) {
    return domain.replace(/[^a-zA-Z0-9._-]/g, '_');
  }

  /**
   * Apprentissage cross-target (transfère des patterns entre cibles)
   */
  crossTargetLearning() {
    const allProfiles = Array.from(this.profiles.values());
    if (allProfiles.length < 2) return;

    // Agrégation des taux de succès
    const globalRates = {};
    for (const p of allProfiles) {
      for (const [key, stats] of Object.entries(p.learning.successRateByType)) {
        if (!globalRates[key]) globalRates[key] = { attempts: 0, successes: 0 };
        globalRates[key].attempts += stats.attempts;
        globalRates[key].successes += stats.successes;
      }
    }

    // Mise à jour de tous les profils avec les taux globaux
    for (const p of allProfiles) {
      for (const [key, stats] of Object.entries(globalRates)) {
        if (!p.learning.successRateByType[key]) {
          p.learning.successRateByType[key] = { ...stats };
        }
      }
    }
  }

  getStatus() {
    return {
      profilesCached: this.profiles.size,
      totalActions: this.learningState.totalActions,
      successRate: this.learningState.totalActions > 0
        ? (this.learningState.successfulActions / this.learningState.totalActions * 100).toFixed(1) + '%'
        : '0%',
      phaseEffectiveness: this.learningState.phaseEffectiveness,
      topTools: Object.entries(this.learningState.toolEffectiveness)
        .sort((a, b) => b[1].attempts - a[1].attempts)
        .slice(0, 10)
        .map(([tool, stats]) => ({
          tool,
          attempts: stats.attempts,
          successRate: stats.attempts > 0 ? (stats.successes / stats.attempts * 100).toFixed(0) + '%' : '0%'
        }))
    };
  }
}

module.exports = IntelAmplifier;