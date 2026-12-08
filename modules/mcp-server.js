#!/usr/bin/env node
/**
 * MCP (Module Communication Protocol) Server v1
 * Remplace les subprocess fragiles par un protocole structuré
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const EventEmitter = require('events');

class MCPServer extends EventEmitter {
  constructor(config = {}) {
    super();
    this.config = { requestTimeout: config.requestTimeout || 300000, maxRetries: config.maxRetries || 2, ...config };
    this.tools = new Map();
    this.metrics = { totalCalls: 0, successful: 0, failed: 0, byTool: {} };
    this._initBuiltinTools();
  }

  _initBuiltinTools() {
    const defs = {
      httpx:{handler:'httpProbe',category:'recon',timeout:60000},
      whatweb:{handler:'techDetect',category:'recon',timeout:60000},
      nuclei:{handler:'vulnScan',category:'scan',timeout:300000},
      ffuf:{handler:'fuzz',category:'recon',timeout:300000},
      nmap:{handler:'portScan',category:'recon',timeout:600000},
      sqlmap:{handler:'sqli',category:'exploit',timeout:600000},
      browser:{handler:'browserAutomation',category:'recon',timeout:90000},
    };
    for (const [n,cfg] of Object.entries(defs)) this.tools.set(n, {name:n,cfg,builtin:true});
  }

  async call(toolName, params = {}) {
    const tool = this.tools.get(toolName);
    if (!tool) throw new Error(`MCP: Tool '${toolName}' unknown`);
    const callId = crypto.randomBytes(8).toString('hex');
    const start = Date.now();
    this.metrics.totalCalls++;
    this.metrics.byTool[toolName] = (this.metrics.byTool[toolName]||0)+1;
    try {
      const handler = this[tool.cfg.handler];
      if (!handler) throw new Error(`No handler for ${tool.cfg.handler}`);
      const data = await handler.call(this, params);
      this.metrics.successful++;
      return { success:true, callId, tool:toolName, elapsed:Date.now()-start, data, structured:true };
    } catch (err) {
      this.metrics.failed++;
      return { success:false, callId, tool:toolName, error:err.message, elapsed:Date.now()-start, structured:true };
    }
  }

  async httpProbe(params) {
    const {target, timeout=30000} = params;
    const axios = require('axios');
    const results = [];
    const targets = Array.isArray(target) ? target : [target];
    for (const url of targets) {
      try {
        const u = url.startsWith('http') ? url : `https://${url}`;
        const r = await axios({method:'GET',url:u,timeout,maxRedirects:5,validateStatus:()=>true,
          headers:{'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}});
        results.push({url,status:r.status,server:r.headers['server']||'',
          title:(r.data||'').match(/<title>([^<]*)<\/title>/i)?.[1]||'',
          contentType:r.headers['content-type']||'',
          technologies:this._detectTech(r.headers,r.data||'')});
      } catch(e) { results.push({url,error:e.message,status:0}); }
    }
    return results;
  }

  async techDetect(params) { return this.httpProbe(params); }

  _detectTech(headers, body) {
    const techs = [];
    const sigs = {nginx:[/nginx/i],apache:[/apache/i],cloudflare:[/cloudflare/i,'cf-ray'],
      wordpress:[/wp-content|wp-includes/],react:[/react|__NEXT_DATA__|_next/i],
      vue:[/vue\.js|nuxt/i],angular:[/angular|ng-/i],django:[/django|csrfmiddlewaretoken/i],
      laravel:[/laravel|livewire/i],express:[/express/i],jquery:[/jquery/i],
      bootstrap:[/bootstrap/i],php:[/\.php|php/i]};
    for (const [tech,patterns] of Object.entries(sigs)) {
      for (const p of patterns) {
        if (typeof p === 'string') { if (headers[p]||(body&&body.includes(p))){techs.push(tech);break;} }
        else if (p.test(body||'')||p.test(JSON.stringify(headers))){techs.push(tech);break;}
      }
    }
    return [...new Set(techs)];
  }

  async vulnScan(params) {
    const {target}=params;
    const f=[];
    const c=[this._checkMissingHeaders(target),this._checkOpenAdmin(target),this._checkDirList(target)];
    for (const r of await Promise.allSettled(c)) if (r.status==='fulfilled'&&r.value) f.push(...r.value);
    return f;
  }

  async _checkMissingHeaders(url) {
    try {
      const axios=require('axios');
      const r=await axios.get(url,{timeout:10000,validateStatus:()=>true});
      const h=r.headers;
      const m=[];
      if(!h['strict-transport-security']) m.push('HSTS');
      if(!h['x-content-type-options']) m.push('X-Content-Type-Options');
      if(!h['x-frame-options']) m.push('X-Frame-Options');
      if(!h['content-security-policy']) m.push('CSP');
      return m.length>2 ? [{type:'missing_headers',severity:'medium',detail:`Missing: ${m.join(',')}`}] : [];
    } catch { return []; }
  }

  async _checkOpenAdmin(url) {
    const axios=require('axios');
    for (const p of ['/admin','/wp-admin','/login','/cpanel']) {
      try { const r=await axios.get(url+p,{timeout:5000,validateStatus:()=>true});
        if([200,401,403].includes(r.status)) return [{type:'admin_exposed',severity:'medium',detail:`${url+p}`}];
      } catch {}
    } return [];
  }

  async _checkDirList(url) {
    const axios=require('axios');
    for (const p of ['/images/','/uploads/','/backups/']) {
      try { const r=await axios.get(url+p,{timeout:5000,validateStatus:()=>true});
        if(/Index of|Parent Directory/.test(r.data||'')) return [{type:'dir_listing',severity:'medium',detail:`${url+p}`}];
      } catch {}
    } return [];
  }

  async fuzz(params) {
    const {target,wordlist=[]}=params;
    const axios=require('axios');
    const words=wordlist.length>0?wordlist:['admin','login','api','config','.env','robots.txt','swagger','graphql','.git/config','health','status','backup'];
    const res=[];
    const base=target.replace(/\/+$/,'');
    for(const w of words) {
      try { const r=await axios.get(`${base}/${w}`,{timeout:5000,validateStatus:()=>true});
        if([200,301,302,401,403].includes(r.status)) res.push({url:`${base}/${w}`,status:r.status});
      } catch {}
    } return res;
  }

  async portScan(params) {
    const {target,ports=[21,22,25,53,80,443,3306,3389,5432,6379,8080,8443,27017],timeout=2000}=params;
    const net=require('net');
    const host=target.replace(/^https?:\/\//,'').split('/')[0].split(':')[0];
    const res=[];
    for(let i=0;i<ports.length;i+=30) {
      const batch=ports.slice(i,i+30);
      const c=batch.map(p=>new Promise(resolve=>{
        const s=new net.Socket(); s.setTimeout(timeout);
        s.on('connect',()=>{s.destroy();resolve({port:p,state:'open'});});
        s.on('error',()=>resolve({port:p,state:'closed'}));
        s.on('timeout',()=>{s.destroy();resolve({port:p,state:'filtered'});});
        s.connect(p,host);
      }));
      res.push(...(await Promise.all(c)).filter(r=>r.state==='open'));
    } return res;
  }

  async sqli(params) {
    const {url,param='id'}=params;
    const axios=require('axios');
    const payloads=["'","' OR '1'='1","' UNION SELECT NULL--","' AND SLEEP(3)--"];
    for(const p of payloads) {
      const u=`${url.split('?')[0]}?${param}=${encodeURIComponent(p)}`;
      try {
        const start=Date.now();
        const r=await axios.get(u,{timeout:15000,validateStatus:()=>true});
        if(Date.now()-start>3000) return [{type:'time_based_sqli',severity:'critical',param,payload:p}];
        if(/sql|SQL|ORA-|Unclosed quotation/.test(JSON.stringify(r.data||''))) return [{type:'error_based_sqli',severity:'high',param,payload:p}];
      } catch {}
    } return [];
  }

  async browserAutomation(params) {
    const {url,screenshot:takeSs=false}=params;
    try {
      const {chromium}=require('playwright');
      const b=await chromium.launch({headless:true,args:['--no-sandbox','--disable-setuid-sandbox']});
      const ctx=await b.newContext({viewport:{width:1920,height:1080}});
      const p=await ctx.newPage();
      await p.goto(url,{waitUntil:'networkidle',timeout:30000});
      await p.waitForLoadState('networkidle');
      const c=await p.content();
      const text=await p.innerText('body');
      const links=await p.$$eval('a[href]',els=>els.map(a=>a.href).filter(h=>h.startsWith('http')));
      const spaDetected=/__NEXT_DATA__|ng-version|__NUXT__|_nuxt\//.test(c);
      const res={title:await p.title(),spaDetected,spaType:/__NEXT_DATA__/.test(c)?'Next.js':/ng-version/.test(c)?'Angular':/__NUXT__/.test(c)?'Nuxt':'React/SPA',
        links:links.length,bodyLength:c.length,textPreview:text.slice(0,3000),rendered:true};
      if(takeSs) {
        const ssPath=path.join(__dirname,'..','screenshots',`spa_${Date.now()}.png`);
        if(!fs.existsSync(path.dirname(ssPath))) fs.mkdirSync(path.dirname(ssPath),{recursive:true});
        await p.screenshot({path:ssPath,fullPage:true});
        res.screenshot=ssPath;
      }
      await b.close();
      return res;
    } catch(e) { return {error:e.message,rendered:false}; }
  }

  getMetrics() { return {...this.metrics,uptime:process.uptime()}; }
  listTools() { return Array.from(this.tools.entries()).map(([n,t])=>({name:n,handler:t.cfg.handler,category:t.cfg.category})); }
}

module.exports = MCPServer;

