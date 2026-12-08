/**
 * OMNI DEV LAB — mini serveur web vulnérable dédié aux tests de campagne
 * Exposition : 127.0.0.1:8899 (recon, web, XSS, sqli detection)
 * Ne pas exposer hors loopback — uniquement pour validation du moteur.
 */
'use strict';
const http = require('http');

const PORT = process.env.LAB_PORT || 8899;

const PATTERNS = {
  sqlError: /(\bselect\b|\bunion\b|['"]?\bor\b['"]?|\b--\b)/i,
};

function render(params, path) {
  const p = path === '/' ? 'index' : path.replace(/^\//, '').split('/')[0];

  // XSS réfléchi (le plus simple possible)
  if (p === 'search' || p === 'xss') {
    const q = params.get('q') || '';
    return `<!DOCTYPE html><html><head><title>Lab — Recherche</title></head><body>
<h1>Résultats de recherche pour :</h1>
<div>${q}</div>
<form action="/search"><input name="q" value="${q}"><button>Go</button></form>
</body></html>`;
  }

  // Formulaire de login (cible SQLi)
  if (p === 'login' || p === 'sqli') {
    const user = params.get('user') || '';
    const pass = params.get('pass') || '';
    let out = `<!DOCTYPE html><html><head><title>Lab — Login</title></head><body>
<h1>Connexion</h1>
<form action="/login" method="post">
  <input name="user" placeholder="user"><input type="password" name="pass">
  <button>Login</button>
</form>`;
    if (user || pass) {
      if (user === 'admin' && pass === 'admin') {
        out += `<p class="ok">Welcome admin <a href="/admin/">panel</a></p>`;
      } else if (PATTERNS.sqlError.test(user) || PATTERNS.sqlError.test(pass)) {
        out += `<p class="err">MySQL error 1064 : You have an error in your SQL syntax near '<b>${user || pass}</b>'</p>`;
        out += `<p class="err">You are in sqlmap territory at least. (paramètre ${user ? 'user' : 'pass'})$</p>`;
      } else {
        out += `<p>Identifiants non reconnus (${user})</p>`;
      }
    }
    out += '\n</body></html>';
    return out;
  }

  // Page d'accueil
  return `<!DOCTYPE html><html><head><title>OMNI Dev Lab</title></head><body>
<h1>OMNI Dev Lab — serveur de test</h1>
<form action="/login" method="post">
  <input name="user" placeholder="user"><input type="password" name="pass">
  <button>Login</button>
</form>
<ul>
<li><a href="/search?q=test">Recherche (XSS réfléchi)</a></li>
<li><a href="/login">Login</a></li>
<li><a href="/admin/">Admin</a></li>
<li><a href="/robots.txt">robots</a></li>
</ul>
</body></html>`;
}

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', c => { body += c; if (body.length > 1e5) req.destroy(); });
  req.on('end', () => {
    // Robustesse anti-fuzzing : une URL malformée (payload XSS/DAST, caractères ANSI)
    // ne doit jamais faire planter le serveur — 400 silencieux.
    let u;
    try { u = new URL(req.url, 'http://127.0.0.1'); }
    catch { res.writeHead(400); return res.end('Bad Request'); }
    const params = u.searchParams;
    // Body POST (user=..&pass=..) → autorise la soumission de formulaire (hydra/sqldump)
    if (req.method === 'POST' && body) {
      for (const [k, v] of new URLSearchParams(body)) params.append(k, v);
    }
    if (u.pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Server': 'Apache/2.4.54 (Debian) PHP/7.4' });
      return res.end('User-agent: *\nDisallow: /admin/\nDisallow: /backup.zip\n');
    }
    if (u.pathname === '/backup.zip') {
      res.writeHead(200, { 'Content-Type': 'application/zip' });
      return res.end('fakezip');
    }
    if (u.pathname === '/.env' || u.pathname === '/config.json' || u.pathname === '/phpinfo.php') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end('DB_PASS=lab_secret_123\nAPI_KEY=lab_test_key');
    }
    res.writeHead(200, { 'Content-Type': 'text/html', 'Server': 'Apache/2.4.54 (Debian) PHP/7.4', 'X-Powered-By': 'PHP/7.4' });
    res.end(render(params, u.pathname));
  });
});

server.listen(PORT, '127.0.0.1', () => console.log(`[LAB] http://127.0.0.1:${PORT} up (bind loopback)`));