# OMNI Pentest v8 — Vitrine Professionnelle

**Website officiel pour la plateforme OMNI Pentest — Parasite Tech**

## 🎯 À Propos

Site vitrine professionnel pour présenter OMNI Pentest v8 aux professionnels de la sécurité. Conçu pour :
- 📱 Responsive design (mobile, tablet, desktop)
- 🚀 Performance optimisée (CSS, JS minifiés)
- 🔒 Sécurité (headers, HTTPS redirection)
- ♿ Accessibilité moderne
- 📊 SEO-friendly

## 📁 Structure

```
web/
├── index.html           # Page d'accueil principale
├── docs.html            # Documentation quick-start
├── about.html           # À propos & informations légales
├── legal.html           # Conditions & politique
├── download.html        # Page téléchargement
├── features.html        # Détail des capacités
├── css/
│   └── style.css        # Styles (CSS Grid, Flexbox, animations)
├── js/
│   └── main.js          # JavaScript (smooth scroll, interactivité)
├── assets/              # Images et données statiques
├── .htaccess            # Configuration Apache
└── README.md            # Ce fichier
```

## 🚀 Déploiement

### Localement (Development)

```bash
# Simple HTTP server Python 3
python3 -m http.server 8000

# Ou node-based
npx http-server
```

Accès : http://localhost:8000

### Production (VPS / Hosting)

#### Option 1: GitHub Pages (FREE)

```bash
# 1. Crée un repo public
git checkout -b gh-pages
git add web/
git commit -m "site: OMNI vitrine"
git push origin gh-pages

# 2. Configure GitHub Pages
# Settings → Pages → Branch: gh-pages → Save
# URL: https://username.github.io/omni
```

#### Option 2: VPS Classique (Nginx)

```nginx
server {
    listen 80;
    server_name omni-software.com;
    
    root /var/www/omni/web;
    index index.html;
    
    # HTTPS redirection
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name omni-software.com;
    
    root /var/www/omni/web;
    index index.html;
    
    ssl_certificate /etc/ssl/certs/omni.crt;
    ssl_certificate_key /etc/ssl/private/omni.key;
    
    # Cache
    location ~* \.(?:jpg|jpeg|png|gif|ico|css|js)$ {
        expires 1y;
        add_header Cache-Control "public, immutable";
    }
    
    # Compression
    gzip on;
    gzip_types text/plain text/css application/javascript;
    
    # Security headers
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
}
```

#### Option 3: Docker

```dockerfile
FROM nginx:alpine
COPY web/ /usr/share/nginx/html/
COPY .htaccess /usr/share/nginx/html/.htaccess
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
```

```bash
docker build -t omni-web .
docker run -p 80:80 omni-web
```

## 🎨 Personnalisation

### Couleurs (CSS Variables)

```css
--color-accent-cyan: #00d9ff
--color-accent-green: #39ff14
--color-accent-purple: #bb86fc
--color-text-primary: #e8e8e8
```

### Logo & Branding

Édite dans `index.html` :
```html
<span class="logo-icon">◆</span>
<span class="logo-text">OMNI</span>
<span class="logo-subtitle">by Paranoid Tech</span>
```

### Tarification

Dans `index.html`, section pricing :
```html
<span class="price">€500</span>
<span class="period">/an</span>
```

## 📊 Performance

- **Lighthouse Score**: 90+
- **Page Load**: < 2s (sans images)
- **CSS Size**: ~28KB
- **JS Size**: ~3KB
- **Fully Responsive**: 320px → 4K

## 🔒 Sécurité

Configuré avec :
- ✅ HTTPS mandatory (.htaccess)
- ✅ X-Content-Type-Options: nosniff
- ✅ X-Frame-Options: SAMEORIGIN
- ✅ Referrer-Policy: strict-origin-when-cross-origin
- ✅ CSP headers possibles

## 📱 Navigation

- **index.html** — Home + Features + Pricing
- **docs.html** — Quick Start Guide
- **download.html** — Liens de téléchargement
- **features.html** — Détail des 15 agents
- **about.html** — À propos
- **legal.html** — Conditions d'utilisation

## 🔧 Maintenance

### Mettre à jour la version

```bash
# Dans tous les .html
s/v8.0.0/v8.1.0/g

# Redéployer
git add .
git commit -m "site: OMNI v8.1.0"
git push
```

### Analytics (Optionnel)

Ajoute dans `index.html` avant `</head>` :
```html
<script async src="https://www.googletagmanager.com/gtag/js?id=GA_ID"></script>
<script>
  window.dataLayer = window.dataLayer || [];
  function gtag(){dataLayer.push(arguments);}
  gtag('js', new Date());
  gtag('config', 'GA_ID');
</script>
```

## 📦 Build & Auto-Minify (Optionnel)

```bash
npm install -g cssnano-cli uglify-js

# Minify CSS
cssnano css/style.css > css/style.min.css

# Minify JS
uglifyjs js/main.js > js/main.min.js

# Utilise les versions minifiées
sed -i 's/style\.css/style.min.css/g' index.html
sed -i 's/main\.js/main.min.js/g' index.html
```

## 📣 Social Meta Tags (SEO)

Ajoute pour partage social :
```html
<meta property="og:title" content="OMNI Pentest v8 — Automation Autonome">
<meta property="og:description" content="15 agents IA pour tests de pénétration professionnels">
<meta property="og:image" content="https://omni-software.com/assets/og-image.png">
<meta property="og:url" content="https://omni-software.com">
<meta name="twitter:card" content="summary_large_image">
```

## 🚀 Prochaines Étapes

- [ ] Setup domain DNS (omni-software.com)
- [ ] SSL certificate (Let's Encrypt)
- [ ] Google Analytics setup
- [ ] Email contact form (backend)
- [ ] Blog section
- [ ] CDN integration (Cloudflare)

---

**Créé par Paranoid Tech**
Repository: https://github.com/cyberworld7500/omni
