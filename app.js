"use strict";
/* SSK ProofTrail — original autonomous security testing console.
   Lab engine = simulated execution of the real planner/worker workflow.
   Passive checks (DNS-over-HTTPS, HTTPS timing, robots.txt, security.txt) are live. */
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const uid=()=>Math.random().toString(36).slice(2,9);
const nowT=()=>new Date().toLocaleTimeString("en-IN",{hour12:false});
const SEVS=["critical","high","medium","low","info"];
const SEV_SCORE={critical:9.5,high:7.8,medium:5.4,low:3.1,info:1.0};

function hashSeed(str){let h=2166136261;for(let i=0;i<str.length;i++){h^=str.charCodeAt(i);h=Math.imul(h,16777619)}return h>>>0}
function rng(seed){let a=seed>>>0;return()=>{a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296}}

let state={tasks:[],activeTaskId:null,theme:"paper",view:"dashboard"};
try{const saved=JSON.parse(localStorage.getItem("ssk-prooftrail-v1")||"null");if(saved&&Array.isArray(saved.tasks))state=saved}catch(e){}
function save(){try{localStorage.setItem("ssk-prooftrail-v1",JSON.stringify(state))}catch(e){}}
const task=()=>state.tasks.find(t=>t.id===state.activeTaskId)||state.tasks[0]||null;

function audit(t,msg){t.audit.unshift({ts:nowT(),msg});t.audit=t.audit.slice(0,300)}
function logEv(t,msg){t.log.unshift({ts:nowT(),msg});t.log=t.log.slice(0,200)}
function toast(msg){const el=$("#toast");el.textContent=msg;el.hidden=false;clearTimeout(el._t);el._t=setTimeout(()=>el.hidden=true,3400)}

/* ---------- intent catalogue (original lab workflow) ---------- */
const INTENTS=[
 {kind:"recon",title:"Map public surface",worker:"scout",risky:false,asset:"domain"},
 {kind:"dns",title:"Enumerate DNS records",worker:"scout",risky:false,asset:"domain"},
 {kind:"tls",title:"Inspect TLS posture",worker:"scout",risky:false,asset:"service"},
 {kind:"headers",title:"Audit security headers",worker:"auditor",risky:false,asset:"endpoint"},
 {kind:"exposed",title:"Probe exposed files",worker:"auditor",risky:true,asset:"endpoint"},
 {kind:"auth",title:"Map authentication surface",worker:"auditor",risky:false,asset:"endpoint"},
 {kind:"session",title:"Review session cookie flags",worker:"auditor",risky:false,asset:"endpoint"},
 {kind:"injection",title:"Test injection surface (lab)",worker:"prober",risky:true,asset:"endpoint"},
 {kind:"access",title:"Check access-control boundaries (lab)",worker:"prober",risky:true,asset:"endpoint"},
 {kind:"rate",title:"Check rate limiting on login (lab)",worker:"prober",risky:true,asset:"endpoint"},
 {kind:"cors",title:"Review CORS policy",worker:"auditor",risky:false,asset:"endpoint"},
 {kind:"errors",title:"Inspect error handling",worker:"auditor",risky:false,asset:"endpoint"},
 {kind:"retest",title:"Retest open findings",worker:"verifier",risky:false,asset:"domain"},
 {kind:"report",title:"Compile evidence report",worker:"verifier",risky:false,asset:"domain"},
];
const SUBS=["www","app","api","mail","dev","staging","admin","portal"];
const PATHS=["/","/login","/api/health","/robots.txt","/.well-known/security.txt","/admin","/api/users","/reset-password"];

function newTask(o){
  const t={id:uid(),sample:!!o.sample,name:o.goal.slice(0,64),goal:o.goal,target:o.target,intensity:o.intensity,
    approvalMode:o.approvalMode,maxSteps:o.maxSteps,maxTokens:o.maxTokens,
    scope:{allowed:o.allowed||"",deny:o.deny||"",confirmed:true},
    status:"ready",createdAt:new Date().toISOString(),seed:hashSeed(o.target+o.goal),
    step:0,tokensUsed:0,noise:0,assets:[],intents:[],facts:[],findings:[],traffic:[],audit:[],log:[],approvals:[],realChecksDone:false};
  t.assets.push({id:"a-domain",label:o.target,type:"domain",parentId:null,tested:false});
  audit(t,`Task created. Scope confirmed by operator. Allowed: ${t.scope.allowed||o.target+" only"}. Deny: ${t.scope.deny||"none"}.`);
  logEv(t,`Planner received goal: "${o.goal}"`);
  return t;
}
function denied(t,label){return t.scope.deny.split(",").map(s=>s.trim().toLowerCase()).filter(Boolean).some(d=>label.toLowerCase().includes(d.replace("/*","")))}
function addAsset(t,label,type,parentId){
  if(denied(t,label)){logEv(t,`Scope gate: skipped deny-listed ${label}`);return null}
  let a=t.assets.find(x=>x.label===label);
  if(!a){a={id:"a-"+uid(),label,type,parentId:parentId||"a-domain",tested:false};t.assets.push(a)}
  return a;
}
function addFact(t,intentId,text,assetId){const f={id:"f-"+uid(),intentId,text,assetId:assetId||"a-domain",ts:nowT()};t.facts.push(f);return f}
function addFinding(t,o){
  const key=(o.title+"|"+o.asset).toLowerCase();
  const dup=t.findings.find(f=>f.dedupeKey===key&&f.status!=="false-positive");
  if(dup){dup.seen=(dup.seen||1)+1;logEv(t,`Deduplicated finding "${o.title}" (seen ${dup.seen}×) — receipt kept once.`);return dup}
  const f={id:"find-"+uid(),dedupeKey:key,seen:1,status:"open",ts:nowT(),score:SEV_SCORE[o.severity],...o};
  t.findings.push(f);audit(t,`Finding raised [${o.severity}] ${o.title} on ${o.asset} (${o.source}).`);
  return f;
}
function addTraffic(t,req,res,source){t.traffic.unshift({id:"tr-"+uid(),ts:nowT(),req,res,source});t.traffic=t.traffic.slice(0,120);t.noise=Math.min(100,t.noise+2)}

/* ---------- sample task (clearly labelled, deletable) ---------- */
function seedSample(){
  const t=newTask({sample:true,goal:"Sample: prove whether the demo login surface is hardened",target:"demo.example.com",
    intensity:"standard",approvalMode:"ask",maxSteps:24,maxTokens:60000,allowed:"demo.example.com, app.demo.example.com",deny:"billing.demo.example.com"});
  const r=rng(t.seed);
  const app=addAsset(t,"app.demo.example.com","subdomain","a-domain");
  const api=addAsset(t,"api.demo.example.com","subdomain","a-domain");
  const https=addAsset(t,"https://app.demo.example.com","service",app.id);
  const login=addAsset(t,"app.demo.example.com/login","endpoint",https.id);
  [t.assets[0],app,api,https,login].forEach(a=>a.tested=true);
  const done=[0,1,2,3,5,6];
  done.forEach((i,n)=>{const it=INTENTS[i];t.intents.push({id:"i-"+uid(),...it,status:"done",assetId:login.id,order:n})});
  t.step=6;t.tokensUsed=14200;t.noise=18;t.status="paused";
  addFact(t,t.intents[0].id,"2 subdomains answered in scope: app, api. billing.* skipped by deny gate.",app.id);
  addFact(t,t.intents[2].id,"TLS 1.3 negotiated (lab); certificate valid, 61 days remaining.",https.id);
  addFinding(t,{title:"Missing Content-Security-Policy header",severity:"medium",asset:"app.demo.example.com/login",source:"lab engine",
    why:"No CSP means injected markup, if ever reflected, runs unrestricted. Scored medium: needs a separate injection flaw to exploit, but removes the safety net.",
    fix:"Serve a restrictive Content-Security-Policy (default-src 'self'; object-src 'none'; base-uri 'self') and roll out with report-only first.",
    evidence:{req:"GET /login HTTP/1.1\nHost: app.demo.example.com\nUser-Agent: ProofTrail-lab/1.0",res:"HTTP/1.1 200 OK\nContent-Type: text/html\nX-Content-Type-Options: nosniff\n(no Content-Security-Policy header present)"}});
  addFinding(t,{title:"Session cookie missing SameSite attribute",severity:"low",asset:"app.demo.example.com/login",source:"lab engine",
    why:"Without SameSite, the session cookie rides cross-site requests, widening CSRF surface. Low because a CSRF token was also observed.",
    fix:"Set SameSite=Lax (or Strict for admin areas) on session cookies, alongside Secure and HttpOnly.",
    evidence:{req:"POST /login HTTP/1.1\nHost: app.demo.example.com\nContent-Type: application/x-www-form-urlencoded",res:"HTTP/1.1 302 Found\nSet-Cookie: session=…; Secure; HttpOnly\n(no SameSite attribute)"}});
  const fixed=addFinding(t,{title:"Server version disclosed in banner",severity:"info",asset:"api.demo.example.com",source:"lab engine",
    why:"Version banners help attackers pick known exploits. Informational on its own.",
    fix:"Suppress version tokens in Server / X-Powered-By headers.",
    evidence:{req:"GET /api/health HTTP/1.1\nHost: api.demo.example.com",res:"HTTP/1.1 200 OK\nServer: demo-server/2.4.1"}});
  fixed.status="fixed";
  addTraffic(t,"GET /login HTTP/1.1\nHost: app.demo.example.com","HTTP/1.1 200 OK\nContent-Type: text/html","lab engine");
  addTraffic(t,"GET /api/health HTTP/1.1\nHost: api.demo.example.com","HTTP/1.1 200 OK\n{\"status\":\"ok\"}","lab engine");
  audit(t,"Sample task seeded so the console is explorable. Delete it any time — it is not real data.");
  logEv(t,"Sample paused at step 6 — press Run to watch the trail grow.");
  return t;
}
if(!state.tasks.length){const s=seedSample();state.tasks=[s];state.activeTaskId=s.id;save()}
if(!state.activeTaskId&&state.tasks[0])state.activeTaskId=state.tasks[0].id;
document.documentElement.dataset.theme=state.theme||"paper";

/* ---------- coverage ---------- */
function coverage(t){if(!t.assets.length)return 0;return Math.round(t.assets.filter(a=>a.tested).length/t.assets.length*100)}

/* ---------- planner / worker engine (deterministic, seeded) ---------- */
let engineTimer=null;
function planNext(t){
  const doneKinds=new Set(t.intents.filter(i=>i.status==="done"||i.status==="denied").map(i=>i.kind));
  const pending=t.intents.find(i=>i.status==="pending"||i.status==="awaiting"||i.status==="approved");
  if(pending)return pending;
  const pool=INTENTS.filter(i=>!doneKinds.has(i.kind))
    .filter(i=>t.intensity!=="gentle"||!i.risky)
    .filter(i=>t.intensity!=="gentle"||i.kind!=="injection");
  if(!pool.length)return null;
  const tpl=pool[0];
  const intent={id:"i-"+uid(),...tpl,status:"pending",order:t.intents.length,assetId:"a-domain"};
  t.intents.push(intent);
  logEv(t,`Planner dispatched intent: ${tpl.title} → worker "${tpl.worker}"${tpl.risky?" (risky)":""}.`);
  return intent;
}
function engineStep(t){
  if(!t||t.status==="done"||t.status==="budget-exhausted")return false;
  if(t.step>=t.maxSteps||t.tokensUsed>=t.maxTokens){
    t.status="budget-exhausted";audit(t,`Budget brake: stopped at step ${t.step}/${t.maxSteps}, tokens ${t.tokensUsed}/${t.maxTokens}.`);
    logEv(t,"Budget exhausted — engine stopped itself.");stopEngine();renderAll();return false;
  }
  const intent=planNext(t);
  if(!intent){t.status="done";audit(t,"Planner: no uncovered directions remain. Goal trail complete.");logEv(t,"Trail complete — every direction covered or denied.");stopEngine();renderAll();return false}
  if(intent.risky&&t.approvalMode==="ask"&&intent.status!=="approved"){
    if(intent.status!=="awaiting"){
      intent.status="awaiting";
      t.approvals.unshift({id:"ap-"+uid(),intentId:intent.id,title:intent.title,worker:intent.worker,ts:nowT(),status:"pending",
        reason:"Risky intent in ask-me mode. Approving lets the lab worker run it inside your confirmed scope; denying marks the direction covered-by-decision."});
      t.status="awaiting-approval";audit(t,`Approval requested: ${intent.title}.`);logEv(t,`⏸ Paused for your stamp: ${intent.title}`);
    }
    stopEngine();renderAll();return false;
  }
  runIntent(t,intent);
  t.step++;t.tokensUsed+=900+Math.floor(rng(t.seed+t.step)()*1600);
  if(t.status!=="awaiting-approval")t.status=engineTimer?"running":"paused";
  save();renderAll();
  return true;
}
function runIntent(t,intent){
  const r=rng(t.seed+intent.order*77+t.step*13);
  intent.status="done";intent.doneAt=nowT();
  const host=t.target;
  const sub=SUBS[Math.floor(r()*SUBS.length)]+"."+host;
  const path=PATHS[Math.floor(r()*PATHS.length)];
  logEv(t,`Worker "${intent.worker}" claimed: ${intent.title}`);
  switch(intent.kind){
    case "recon":case "dns":{
      const a=addAsset(t,sub,"subdomain","a-domain");if(a){a.tested=true;intent.assetId=a.id;
        addFact(t,intent.id,`Subdomain ${sub} resolved inside scope (lab).`,a.id)}
      const a2=addAsset(t,"www."+host,"subdomain","a-domain");if(a2)a2.tested=true;
      t.assets[0].tested=true;
      addTraffic(t,`DNS query A ${sub}`,"NOERROR · 1 answer (lab)","lab engine");
      break}
    case "tls":{
      const svc=addAsset(t,"https://"+host,"service","a-domain");if(svc){svc.tested=true;intent.assetId=svc.id}
      if(r()<0.45)addFinding(t,{title:"TLS certificate expires within 21 days",severity:"medium",asset:host,source:"lab engine",
        why:"An expiring certificate becomes an outage and trains users to click through warnings. Medium: time-bound, fully preventable.",
        fix:"Renew now and automate renewal (ACME) with an alert at 30 days.",
        evidence:{req:`TLS ClientHello → ${host}:443 (SNI ${host})`,res:"ServerHello TLS1.3 · cert notAfter = +18 days (lab)"}});
      else addFact(t,intent.id,"TLS 1.3, strong ciphers, certificate healthy (lab).",svc?svc.id:"a-domain");
      addTraffic(t,`TLS handshake ${host}:443`,"TLS 1.3 · ALPN h2 (lab)","lab engine");
      break}
    case "headers":{
      const ep=addAsset(t,host+"/","endpoint","a-domain");if(ep){ep.tested=true;intent.assetId=ep.id}
      const missing=["Content-Security-Policy","Referrer-Policy","Permissions-Policy"].filter(()=>r()<0.55);
      if(missing.length)addFinding(t,{title:"Missing security headers: "+missing.join(", "),severity:missing.includes("Content-Security-Policy")?"medium":"low",asset:host+"/",source:"lab engine",
        why:"Each missing header removes a browser-enforced safety net. Severity reflects the strongest missing control.",
        fix:"Add the missing headers at the edge; start CSP in report-only, then enforce.",
        evidence:{req:`GET / HTTP/1.1\nHost: ${host}`,res:"HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000\n(absent: "+missing.join(", ")+")"}});
      else addFact(t,intent.id,"All checked security headers present (lab).",ep?ep.id:"a-domain");
      addTraffic(t,`GET / HTTP/1.1\nHost: ${host}`,"HTTP/1.1 200 OK (lab)","lab engine");
      break}
    case "exposed":{
      const ep=addAsset(t,host+"/.env","endpoint","a-domain");if(ep){ep.tested=true;intent.assetId=ep.id}
      if(r()<0.4)addFinding(t,{title:"Exposed configuration file reachable (lab)",severity:"high",asset:host+"/.env",source:"lab engine",
        why:"A reachable .env typically leaks secrets that unlock everything else. High even before confirming contents.",
        fix:"Block dotfiles at the server, rotate any secret that was ever in the file, and add a deploy-time check.",
        evidence:{req:`GET /.env HTTP/1.1\nHost: ${host}`,res:"HTTP/1.1 200 OK\nContent-Type: text/plain\n(APP_KEY=… redacted in receipt)"}});
      else addFact(t,intent.id,"/.env, /.git/config, /backup.zip all returned 404/403 (lab).",ep?ep.id:"a-domain");
      addTraffic(t,`GET /.env HTTP/1.1\nHost: ${host}`,"HTTP/1.1 404 (lab)","lab engine");
      break}
    case "auth":{
      const ep=addAsset(t,host+"/login","endpoint","a-domain");if(ep){ep.tested=true;intent.assetId=ep.id}
      addFact(t,intent.id,"Login + password-reset surfaces mapped; reset tokens appear single-use (lab).",ep?ep.id:"a-domain");
      if(r()<0.4)addFinding(t,{title:"Login error reveals whether an account exists",severity:"low",asset:host+"/login",source:"lab engine",
        why:"Different errors for unknown vs known accounts enable enumeration before password attacks. Low alone, useful to an attacker in a chain.",
        fix:"Return one generic error and equalise response timing for both cases.",
        evidence:{req:`POST /login HTTP/1.1\nHost: ${host}\nemail=unknown@${host}`,res:"HTTP/1.1 401\n{\"error\":\"No account for this email\"} (lab)"}});
      addTraffic(t,`POST /login HTTP/1.1\nHost: ${host}`,"HTTP/1.1 401 (lab)","lab engine");
      break}
    case "session":{
      const ep=addAsset(t,host+"/login","endpoint","a-domain");if(ep)intent.assetId=ep.id;
      if(r()<0.5)addFinding(t,{title:"Session cookie missing SameSite attribute",severity:"low",asset:host+"/login",source:"lab engine",
        why:"Without SameSite the cookie rides cross-site requests, widening CSRF surface.",
        fix:"Set SameSite=Lax or Strict, with Secure and HttpOnly.",
        evidence:{req:`POST /login HTTP/1.1\nHost: ${host}`,res:"HTTP/1.1 302 Found\nSet-Cookie: session=…; Secure; HttpOnly (lab)"}});
      else addFact(t,intent.id,"Session cookie carries Secure, HttpOnly, SameSite=Lax (lab).",ep?ep.id:"a-domain");
      break}
    case "injection":{
      const ep=addAsset(t,host+"/search","endpoint","a-domain");if(ep){ep.tested=true;intent.assetId=ep.id}
      if(r()<0.38)addFinding(t,{title:"Reflected input not encoded on search page (lab)",severity:"high",asset:host+"/search",source:"lab engine",
        why:"Reflected, unencoded input is the classic XSS doorway; a crafted link would run script in a victim's session. High because no auth is needed to deliver it.",
        fix:"Contextually encode all reflected output and enforce a strict CSP as the second net.",
        evidence:{req:`GET /search?q=<proof> HTTP/1.1\nHost: ${host}`,res:"HTTP/1.1 200 OK\n…Results for <proof>… (reflected unencoded, lab)"}});
      else addFact(t,intent.id,"Search reflection encoded; SQL error probes returned generic pages (lab).",ep?ep.id:"a-domain");
      addTraffic(t,`GET /search?q=<proof> HTTP/1.1\nHost: ${host}`,"HTTP/1.1 200 OK (lab)","lab engine");
      break}
    case "access":{
      const ep=addAsset(t,host+"/api/users","endpoint","a-domain");if(ep){ep.tested=true;intent.assetId=ep.id}
      if(r()<0.36)addFinding(t,{title:"Object IDs enumerable without ownership check (lab)",severity:"high",asset:host+"/api/users",source:"lab engine",
        why:"Sequential IDs plus no per-object authorization means any logged-in user can read other users' records (IDOR). High: data exposure at scale.",
        fix:"Authorize every object access server-side; prefer unguessable IDs as defence in depth.",
        evidence:{req:`GET /api/users/1042 HTTP/1.1\nHost: ${host}\nAuthorization: Bearer <other-user>`,res:"HTTP/1.1 200 OK\n{\"id\":1042,\"email\":\"…\"} (lab)"}});
      else addFact(t,intent.id,"Cross-account object access returned 403 (lab).",ep?ep.id:"a-domain");
      addTraffic(t,`GET /api/users/1042 HTTP/1.1\nHost: ${host}`,"HTTP/1.1 403 (lab)","lab engine");
      break}
    case "rate":{
      const ep=addAsset(t,host+"/login","endpoint","a-domain");if(ep)intent.assetId=ep.id;
      if(r()<0.45)addFinding(t,{title:"No rate limiting observed on login (lab)",severity:"medium",asset:host+"/login",source:"lab engine",
        why:"Unthrottled login invites credential stuffing. Medium: needs valid credential lists, but those are cheap and common.",
        fix:"Per-account + per-IP throttling, breached-password screening, and MFA.",
        evidence:{req:`POST /login ×30 (lab burst)\nHost: ${host}`,res:"30× HTTP/1.1 401 · no 429, no lockout (lab)"}});
      else addFact(t,intent.id,"Login throttling engaged after repeated failures (lab).",ep?ep.id:"a-domain");
      break}
    case "cors":{
      const ep=addAsset(t,host+"/api/health","endpoint","a-domain");if(ep){ep.tested=true;intent.assetId=ep.id}
      if(r()<0.35)addFinding(t,{title:"CORS reflects arbitrary origins with credentials (lab)",severity:"high",asset:host+"/api/health",source:"lab engine",
        why:"Reflecting any Origin while allowing credentials lets any website read authenticated API responses. High where the API carries session data.",
        fix:"Allow-list exact trusted origins; never reflect Origin with credentials.",
        evidence:{req:`GET /api/health HTTP/1.1\nHost: ${host}\nOrigin: https://evil.example`,res:"HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://evil.example\nAccess-Control-Allow-Credentials: true (lab)"}});
      else addFact(t,intent.id,"CORS allow-list is exact-match only (lab).",ep?ep.id:"a-domain");
      addTraffic(t,`GET /api/health HTTP/1.1\nHost: ${host}\nOrigin: https://evil.example`,"HTTP/1.1 200 OK (lab)","lab engine");
      break}
    case "errors":{
      const ep=addAsset(t,host+path,"endpoint","a-domain");if(ep){ep.tested=true;intent.assetId=ep.id}
      if(r()<0.4)addFinding(t,{title:"Stack trace leaked in error page (lab)",severity:"low",asset:host+path,source:"lab engine",
        why:"Stack traces hand attackers framework versions and file paths for free. Low alone, accelerates every other attack.",
        fix:"Generic error pages in production; log details server-side only.",
        evidence:{req:`GET ${path} HTTP/1.1\nHost: ${host}`,res:"HTTP/1.1 500\nTraceback … /srv/app/views.py:88 (lab)"}});
      else addFact(t,intent.id,"Error pages are generic; no internals leaked (lab).",ep?ep.id:"a-domain");
      break}
    case "retest":{
      const open=t.findings.filter(f=>f.status==="open");
      open.slice(0,2).forEach(f=>{f.status="verified";audit(t,`Retest verified still-present: ${f.title}.`)});
      addFact(t,intent.id,open.length?`Retested ${Math.min(2,open.length)} open finding(s); still present, marked verified.`:"No open findings to retest.");
      break}
    case "report":{
      addFact(t,intent.id,`Evidence bundle compiled: ${t.findings.length} finding(s), ${t.facts.length} fact(s), coverage ${coverage(t)}%.`);
      break}
    default:addFact(t,intent.id,"Intent completed (lab).");
  }
  const f=t.facts[t.facts.length-1];
  logEv(t,`✓ ${intent.title} done${f?": "+f.text.slice(0,90):""}`);
}
function startEngine(){const t=task();if(!t)return;
  if(t.status==="done"||t.status==="budget-exhausted"){toast("Trail already complete — create a new task or raise the budget in a fresh task.");return}
  stopEngine();t.status="running";audit(t,"Engine started by operator.");
  const tick=()=>{if(!engineStep(t)){stopEngine();renderAll();return}
    if(t.status==="running")engineTimer=setTimeout(tick,Number($("#sel-speed").value))};
  engineTimer=setTimeout(tick,60);renderAll();
}
function stopEngine(){if(engineTimer){clearTimeout(engineTimer);engineTimer=null}
  const t=task();if(t&&t.status==="running")t.status="paused"}

/* ---------- REAL passive checks (live in browser) ---------- */
async function doh(name,type){
  const url=`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`;
  const res=await fetch(url,{headers:{accept:"application/dns-json"}});
  if(!res.ok)throw new Error("DoH HTTP "+res.status);
  return res.json();
}
async function runRealChecks(t){
  if(!t)return;
  logEv(t,"Real passive checks started (live from your browser)…");renderAll();
  const host=t.target;
  const intentId="real-"+uid();
  t.intents.push({id:intentId,kind:"real",title:"Real passive checks (live)",worker:"browser",risky:false,status:"done",order:t.intents.length,assetId:"a-domain"});
  let txtAll=[],txtOk=false;
  for(const type of ["A","AAAA","MX","TXT","NS"]){
    try{
      const data=await doh(host,type);
      const answers=(data.Answer||[]).map(a=>a.data);
      if(type==="TXT"){txtAll=answers;txtOk=true}
      addTraffic(t,`GET dns.google/resolve?name=${host}&type=${type}`,`Status ${data.Status} · ${answers.length} answer(s): ${answers.slice(0,4).join(" | ")||"—"}`,"real check");
      addFact(t,intentId,`DNS ${type}: ${answers.length?answers.slice(0,4).join(", "):"no records"} (live DoH).`);
      if(type==="MX"&&answers.length)answers.slice(0,2).forEach(m=>{const h=m.split(" ").pop().replace(/\.$/,"");const a=addAsset(t,h,"service","a-domain");if(a)a.tested=true});
    }catch(e){
      addFact(t,intentId,`DNS ${type} check failed in browser (${e.message}) — verify server-side.`);
      addTraffic(t,`GET dns.google/resolve?name=${host}&type=${type}`,`Failed: ${e.message}`,"real check");
    }
  }
  /* SPF / DMARC from real TXT */
  const spf=txtAll.find(x=>x.toLowerCase().includes("v=spf1"));
  if(!txtOk)addFact(t,intentId,"SPF not assessed: TXT query failed in browser — verify server-side. Not counted as missing.");
  else if(!spf)addFinding(t,{title:"No SPF record found (live DNS)",severity:"medium",asset:host,source:"real check",
    why:"Without SPF, anyone can spoof mail from this domain more easily; receivers have one less signal to reject forgeries.",
    fix:"Publish a TXT record: v=spf1 include:<your-mail-provider> -all (adjust to your senders).",
    evidence:{req:`DoH TXT query: ${host}`,res:`Answers: ${txtAll.join(" | ")||"(none)"} — no v=spf1 record`}});
  else addFact(t,intentId,`SPF present: ${spf.slice(0,120)} (live).`);
  try{
    const dmarc=await doh("_dmarc."+host,"TXT");
    const rec=(dmarc.Answer||[]).map(a=>a.data).find(x=>x.toLowerCase().includes("v=dmarc1"));
    addTraffic(t,`GET dns.google/resolve?name=_dmarc.${host}&type=TXT`,rec?rec:"No DMARC record","real check");
    if(!rec)addFinding(t,{title:"No DMARC record found (live DNS)",severity:"medium",asset:"_dmarc."+host,source:"real check",
      why:"DMARC tells receivers what to do with spoofed mail and gives you reports. Without it, SPF/DKIM failures are often still delivered.",
      fix:"Publish _dmarc TXT: v=DMARC1; p=none; rua=mailto:you@"+host+" — then tighten to quarantine/reject.",
      evidence:{req:`DoH TXT query: _dmarc.${host}`,res:"No v=DMARC1 record in answer"}});
    else addFact(t,intentId,`DMARC present: ${rec.slice(0,120)} (live).`);
  }catch(e){addFact(t,intentId,`DMARC check failed in browser (${e.message}) — verify server-side.`)}
  /* HTTPS reachability timing (no-cors: honest limits) */
  try{
    const t0=performance.now();
    await fetch("https://"+host+"/",{mode:"no-cors",cache:"no-store"});
    const ms=Math.round(performance.now()-t0);
    addFact(t,intentId,`HTTPS reachable in ${ms} ms (no-cors timing; status/headers not readable cross-origin — verify server-side).`);
    addTraffic(t,`GET https://${host}/ (no-cors)`,`Opaque response in ${ms} ms — browser hides status/headers`,"real check");
    const svc=addAsset(t,"https://"+host,"service","a-domain");if(svc)svc.tested=true;
  }catch(e){
    addFinding(t,{title:"HTTPS not reachable from browser (live)",severity:"medium",asset:host,source:"real check",
      why:"The browser could not complete an HTTPS request. Could be no TLS, a redirect loop, or network policy — needs server-side confirmation.",
      fix:"Confirm TLS is served on 443 with a valid certificate chain; test from an external vantage point.",
      evidence:{req:`GET https://${host}/ (no-cors)`,res:`Fetch failed: ${e.message}`}});
  }
  /* robots.txt + security.txt (CORS-honest) */
  for(const p of ["/robots.txt","/.well-known/security.txt"]){
    try{
      const res=await fetch("https://"+host+p,{cache:"no-store"});
      const body=(await res.text()).slice(0,300);
      addTraffic(t,`GET https://${host}${p}`,`HTTP ${res.status}\n${body}`,"real check");
      if(res.ok)addFact(t,intentId,`${p} present (HTTP ${res.status}, live). First lines captured in Traffic.`);
      else if(p.includes("security"))addFinding(t,{title:"No security.txt (live check)",severity:"low",asset:host+p,source:"real check",
        why:"security.txt tells researchers where to report flaws. Without it, reports go to random inboxes or nowhere.",
        fix:"Publish /.well-known/security.txt with Contact and Expires fields (RFC 9116).",
        evidence:{req:`GET https://${host}${p}`,res:`HTTP ${res.status}`}});
      else addFact(t,intentId,`${p} returned HTTP ${res.status} (live).`);
    }catch(e){
      addFact(t,intentId,`${p}: blocked by browser CORS/network (${e.message}) — cannot confirm from here, verify server-side. Not counted as missing.`);
      addTraffic(t,`GET https://${host}${p}`,`Blocked in browser: ${e.message} (CORS) — verify server-side`,"real check");
    }
  }
  t.realChecksDone=true;t.assets[0].tested=true;
  audit(t,"Real passive checks completed (live DoH + HTTPS + robots/security.txt attempts).");
  logEv(t,"Real passive checks finished — facts & receipts added to the trail.");
  save();renderAll();
}

/* ---------- rendering ---------- */
let selectedNode=null, selectedTraffic=null;
function setView(v){state.view=v;save();
  $$(".tab").forEach(b=>b.classList.toggle("active",b.dataset.view===v));
  $$(".view").forEach(s=>s.classList.toggle("active",s.id==="view-"+v));
  $("#task-shell").hidden=(v==="dashboard");
  renderAll();
}
function renderAll(){renderDashboard();renderTaskShell();renderTrail();renderAssets();renderFindings();renderApprovals();renderTraffic();renderReport();save()}

function renderDashboard(){
  const all=state.tasks, finds=all.flatMap(t=>t.findings);
  const open=finds.filter(f=>f.status==="open"||f.status==="verified").length;
  const avgCov=all.length?Math.round(all.reduce((s,t)=>s+coverage(t),0)/all.length):0;
  $("#dash-stats").innerHTML=[
    [all.length,"tasks"],[finds.length,"findings kept"],[open,"still open"],[avgCov+"%","avg coverage"],
    [all.reduce((s,t)=>s+t.traffic.length,0),"receipts captured"]
  ].map(([n,l])=>`<div class="stat"><b>${n}</b><span>${l}</span></div>`).join("");
  $("#task-list").innerHTML=all.length?all.map(t=>`
    <button class="task-row" data-open-task="${t.id}">
      <span class="status-stamp st-${t.status}">${t.status.replace("-"," ")}</span>
      <span><span class="t-title">${esc(t.goal)}</span> ${t.sample?'<span class="sample-tag">SAMPLE — deletable</span>':""}
      <br><span class="t-sub">${esc(t.target)} · ${t.intensity} · step ${t.step}/${t.maxSteps} · ${t.findings.length} findings · coverage ${coverage(t)}%</span></span>
      <span class="t-arrow" aria-hidden="true">→</span>
    </button>`).join("")
    :`<div class="empty">No tasks yet. Press “+ New task” — authorization gate first, always.</div>`;
  $$("[data-open-task]").forEach(b=>b.onclick=()=>{state.activeTaskId=b.dataset.openTask;setView("trail")});
  const max=Math.max(1,...SEVS.map(s=>finds.filter(f=>f.severity===s).length));
  $("#severity-receipt").innerHTML=`<div class="receipt-head">FINDINGS BY SEVERITY — ALL TASKS</div>`+
    SEVS.map(s=>{const n=finds.filter(f=>f.severity===s).length;
      return `<div class="sev-bar-row"><span class="sev-${s}">${s}</span><span class="sev-bar"><i style="width:${n/max*100}%;background:var(--sev-${s})"></i></span><span>${n}</span></div>`}).join("")+
    `<p class="mono small dim">Real counts from your tasks. Nothing invented.</p>`;
  const acts=all.flatMap(t=>t.audit.slice(0,4).map(a=>({t:t.target,...a}))).slice(0,7);
  $("#activity-receipt").innerHTML=`<div class="receipt-head">RECENT ACTIVITY</div>`+
    (acts.length?acts.map(a=>`<div class="activity-item"><span class="dim">${a.ts}</span> [${esc(a.t)}] ${esc(a.msg)}</div>`).join(""):`<p class="mono small dim">Nothing yet.</p>`);
}
function renderTaskShell(){
  const t=task();if(!t)return;
  $("#tab-findings-count").textContent=t.findings.length||"";
  const pend=t.approvals.filter(a=>a.status==="pending").length;
  $("#tab-approvals-count").textContent=pend||"";
  $("#task-kicker").textContent=`${t.sample?"SAMPLE TASK · ":""}TARGET ${t.target.toUpperCase()} · ${t.intensity.toUpperCase()} · ${t.approvalMode==="ask"?"ASK-ME APPROVALS":"AUTO APPROVALS"}`;
  $("#task-title").textContent=t.goal;
  $("#task-meta").innerHTML=`scope: ${esc(t.scope.allowed||t.target+" only")} · deny: ${esc(t.scope.deny||"none")} · status <strong>${t.status}</strong> · coverage ${coverage(t)}%`;
  $("#btn-run").textContent=t.status==="running"?"⏸ Pause":"▶ Run";
  const stepPct=Math.min(100,t.step/t.maxSteps*100), tokPct=Math.min(100,t.tokensUsed/t.maxTokens*100);
  const noiseDots="●".repeat(Math.round(t.noise/10))+"○".repeat(10-Math.round(t.noise/10));
  $("#budget-strip").innerHTML=`
    <div class="budget"><label><span>Steps</span><span>${t.step} / ${t.maxSteps}</span></label><div class="meter ${stepPct>85?"hot":""}"><i style="width:${stepPct}%"></i></div></div>
    <div class="budget"><label><span>Token budget</span><span>${t.tokensUsed.toLocaleString()} / ${t.maxTokens.toLocaleString()}</span></label><div class="meter ${tokPct>85?"hot":""}"><i style="width:${tokPct}%"></i></div></div>
    <div class="budget"><label><span>Noise governor</span><span>${t.noise}/100</span></label><div class="noise-dots" aria-label="noise ${t.noise} of 100">${noiseDots}</div></div>
    <div class="budget"><label><span>Coverage</span><span>${t.assets.filter(a=>a.tested).length} / ${t.assets.length} assets</span></label><div class="meter"><i style="width:${coverage(t)}%"></i></div></div>`;
}
/* --- graphs --- */
function nodeBox(x,y,w,kind,label,id,extra=""){
  const short=label.length>30?label.slice(0,29)+"…":label;
  return `<g class="node ${extra}" data-node="${id}" tabindex="0" role="button" aria-label="${esc(kind)} ${esc(label)}">
    <rect x="${x}" y="${y}" width="${w}" height="42" rx="2"></rect>
    <text class="n-kind" x="${x+9}" y="${y+15}">${esc(kind)}</text>
    <text x="${x+9}" y="${y+32}">${esc(short)}</text></g>`;
}
function renderTrail(){
  const t=task();const box=$("#trail-graph");if(!t){box.innerHTML="";return}
  const cols={goal:10,intent:280,fact:560,finding:840};
  const intents=t.intents, facts=t.facts.slice(-14), finds=t.findings;
  const rows=Math.max(intents.length,facts.length,finds.length,1);
  const H=Math.max(240,rows*56+30), W=1080;
  const pos={};
  let svg=`<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Exploration graph">`;
  const goalY=H/2-21;pos.goal={x:cols.goal+230,y:H/2};
  intents.forEach((it,i)=>{pos[it.id]={x:cols.intent,y:20+i*56}});
  facts.forEach((f,i)=>{pos[f.id]={x:cols.fact,y:20+i*56}});
  finds.forEach((f,i)=>{pos[f.id]={x:cols.finding,y:20+i*56}});
  const edge=(a,b,cls="")=>{if(!a||!b)return"";const mx=(a.x+b.x)/2;
    return `<path class="edge ${cls}" d="M${a.x},${a.y} C${mx},${a.y} ${mx},${b.y} ${b.x},${b.y}"/>`};
  intents.forEach(it=>{svg+=edge(pos.goal,{x:cols.intent,y:pos[it.id].y+21})});
  facts.forEach(f=>{const src=pos[f.intentId];if(src)svg+=edge({x:cols.intent+240,y:src.y+21},{x:cols.fact,y:pos[f.id].y+21})});
  finds.forEach(f=>{const src=intents.find(i=>i.status==="done");if(src)svg+=edge({x:cols.fact+240,y:pos[f.id].y+21},{x:cols.finding,y:pos[f.id].y+21},"anchor")});
  svg+=nodeBox(cols.goal,goalY,230,"goal",t.goal,"goal");
  intents.forEach(it=>{svg+=nodeBox(cols.intent,pos[it.id].y,240,it.status+" · "+it.worker,it.title,it.id,it.status==="done"?"":"new-node")});
  facts.forEach(f=>{svg+=nodeBox(cols.fact,pos[f.id].y,240,"fact",f.text,f.id)});
  finds.forEach(f=>{svg+=nodeBox(cols.finding,pos[f.id].y,230,f.severity+" · "+f.status,f.title,f.id)});
  if(!intents.length)svg+=`<text x="300" y="120" font-family="JetBrains Mono" font-size="13" fill="var(--dim)">Press Run — the planner will dispatch the first intent and the trail will grow here.</text>`;
  svg+="</svg>";box.innerHTML=svg;
  box.querySelectorAll("[data-node]").forEach(n=>{n.onclick=()=>showNodeDetail(t,n.dataset.node);
    n.onkeydown=e=>{if(e.key==="Enter")showNodeDetail(t,n.dataset.node)}});
  $("#event-log").innerHTML=t.log.length?t.log.map(l=>`<div><span class="ts">${l.ts}</span> ${esc(l.msg)}</div>`).join(""):`<div class="dim">No events yet.</div>`;
  if(!selectedNode)showNodeDetail(t,"goal",true);
}
function showNodeDetail(t,id,quiet){
  selectedNode=id;const el=$("#node-detail");if(!el)return;
  let html="";
  if(id==="goal")html=`<div class="receipt-head">GOAL</div><p><strong>${esc(t.goal)}</strong></p>
    <dl class="kv"><dt>Target</dt><dd>${esc(t.target)}</dd><dt>Intensity</dt><dd>${t.intensity}</dd>
    <dt>Approvals</dt><dd>${t.approvalMode==="ask"?"ask me before risky steps":"auto within scope"}</dd>
    <dt>Budget</dt><dd>${t.maxSteps} steps · ${t.maxTokens.toLocaleString()} tokens</dd>
    <dt>Scope</dt><dd>${esc(t.scope.allowed||t.target+" only")}</dd><dt>Deny</dt><dd>${esc(t.scope.deny||"none")}</dd></dl>`;
  else{const it=t.intents.find(x=>x.id===id),f=t.facts.find(x=>x.id===id),fd=t.findings.find(x=>x.id===id);
    if(it)html=`<div class="receipt-head">INTENT — ${esc(it.status.toUpperCase())}</div><p><strong>${esc(it.title)}</strong></p>
      <dl class="kv"><dt>Worker</dt><dd>${esc(it.worker)}</dd><dt>Risky</dt><dd>${it.risky?"yes — approval-gated in ask-me mode":"no"}</dd>
      <dt>Anchor asset</dt><dd>${esc((t.assets.find(a=>a.id===it.assetId)||{}).label||"—")}</dd></dl>
      <p class="mono small dim">Anchor links this intent to the asset graph.</p>`;
    else if(f)html=`<div class="receipt-head">FACT · ${f.ts}</div><p>${esc(f.text)}</p>
      <dl class="kv"><dt>Asset</dt><dd>${esc((t.assets.find(a=>a.id===f.assetId)||{}).label||"—")}</dd></dl>`;
    else if(fd)html=`<div class="receipt-head">FINDING — ${esc(fd.severity.toUpperCase())}</div><p><strong>${esc(fd.title)}</strong></p>
      <dl class="kv"><dt>Asset</dt><dd>${esc(fd.asset)}</dd><dt>Status</dt><dd>${fd.status}</dd><dt>Source</dt><dd>${esc(fd.source)}</dd></dl>
      <p><button class="btn small ghost" onclick="document.querySelector('[data-view=findings]').click()">Open in Findings →</button></p>`;
  }
  el.innerHTML=html||`<div class="receipt-head">NODE</div><p class="dim">Select a node.</p>`;
}
function renderAssets(){
  const t=task();const box=$("#asset-graph");if(!t){box.innerHTML="";return}
  $("#coverage-note").textContent=`coverage ${coverage(t)}% · tested assets are stamped ●`;
  const depth=a=>{let d=0,cur=a;while(cur&&cur.parentId){d++;cur=t.assets.find(x=>x.id===cur.parentId)}return d};
  const byDepth={};t.assets.forEach(a=>{const d=depth(a);(byDepth[d]=byDepth[d]||[]).push(a)});
  const maxRows=Math.max(1,...Object.values(byDepth).map(v=>v.length));
  const H=Math.max(220,maxRows*58+30),W=980,pos={};
  let svg=`<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Asset graph">`;
  Object.entries(byDepth).forEach(([d,list])=>list.forEach((a,i)=>{pos[a.id]={x:10+Number(d)*300,y:20+i*58}}));
  t.assets.forEach(a=>{if(a.parentId&&pos[a.parentId]){const p=pos[a.parentId],c=pos[a.id],mx=(p.x+260+c.x)/2;
    svg+=`<path class="edge" d="M${p.x+260},${p.y+21} C${mx},${p.y+21} ${mx},${c.y+21} ${c.x},${c.y+21}"/>`}});
  t.assets.forEach(a=>{svg+=nodeBox(pos[a.id].x,pos[a.id].y,260,(a.tested?"● tested · ":"○ untested · ")+a.type,a.label,"asset:"+a.id)});
  svg+="</svg>";box.innerHTML=svg;
  box.querySelectorAll("[data-node]").forEach(n=>n.onclick=()=>{
    const a=t.assets.find(x=>x.id===n.dataset.node.slice(6));if(!a)return;
    const relF=t.facts.filter(f=>f.assetId===a.id),relFind=t.findings.filter(f=>f.asset.includes(a.label)||a.label.includes(f.asset));
    $("#asset-detail").innerHTML=`<div class="receipt-head">ASSET — ${esc(a.type.toUpperCase())}</div>
      <p><strong>${esc(a.label)}</strong></p>
      <dl class="kv"><dt>Tested</dt><dd>${a.tested?"yes":"not yet"}</dd><dt>Facts</dt><dd>${relF.length}</dd><dt>Findings</dt><dd>${relFind.length}</dd></dl>
      ${relF.map(f=>`<p class="mono small">· ${esc(f.text)}</p>`).join("")}`;
  });
  $("#asset-detail").innerHTML=$("#asset-detail").innerHTML||`<div class="receipt-head">ASSET</div><p class="dim">Click an asset node.</p>`;
  if(!$("#asset-detail").textContent.trim())$("#asset-detail").innerHTML=`<div class="receipt-head">ASSET</div><p class="dim">Click an asset node.</p>`;
  const untested=t.assets.filter(a=>!a.tested);
  $("#coverage-body").innerHTML=`<p><strong>${coverage(t)}%</strong> of discovered assets tested (${t.assets.filter(a=>a.tested).length}/${t.assets.length}).</p>
    ${untested.length?`<p class="mono small">Untested: ${untested.map(a=>esc(a.label)).join(", ")}</p>`:`<p class="mono small dim">Every discovered asset has been touched by an intent or a real check.</p>`}`;
}

function renderFindings(){
  const t=task();const box=$("#findings-list");if(!t){box.innerHTML="";return}
  const q=($("#find-search").value||"").toLowerCase(),sev=$("#find-sev").value,st=$("#find-status").value,sort=$("#find-sort").value;
  let list=t.findings.filter(f=>(!q||(f.title+" "+f.asset).toLowerCase().includes(q))&&(!sev||f.severity===sev)&&(!st||f.status===st));
  list=[...list].sort((a,b)=>sort==="severity"?SEVS.indexOf(a.severity)-SEVS.indexOf(b.severity):sort==="score"?b.score-a.score:0);
  if(sort==="newest")list.reverse();
  $("#find-count").textContent=`${list.length} of ${t.findings.length} findings`;
  box.innerHTML=list.length?list.map(f=>`
   <article class="finding" id="${f.id}">
    <div class="finding-head"><h3>${esc(f.title)}</h3><span class="sev-stamp sev-${f.severity}">${f.severity} · ${f.score.toFixed(1)}</span></div>
    <div class="finding-meta">${esc(f.asset)} · ${esc(f.source)} · ${f.ts} · status <strong>${f.status}</strong>${f.seen>1?` · seen ${f.seen}× (deduplicated)`:""}</div>
    <p><strong>Why this severity:</strong> ${esc(f.why)}</p>
    <p><strong>Fix:</strong> ${esc(f.fix)}</p>
    <details><summary>Evidence receipt — request / response pair</summary>
      <div class="evidence-grid">
        <div><h4>Request</h4><pre class="evidence">${esc(f.evidence.req)}</pre></div>
        <div><h4>Response</h4><pre class="evidence">${esc(f.evidence.res)}</pre></div>
      </div></details>
    <div class="finding-actions">
      <button class="btn small ghost" data-retest="${f.id}">↻ Retest</button>
      ${["open","verified","fixed","false-positive"].map(s=>`<button class="btn small ${f.status===s?"solid":"ghost"}" data-set-status="${f.id}:${s}">${s}</button>`).join("")}
    </div>
   </article>`).join("")
   :`<div class="empty">No findings match. Run the engine or the real checks — receipts will land here.</div>`;
  box.querySelectorAll("[data-set-status]").forEach(b=>b.onclick=()=>{const[id,s]=b.dataset.setStatus.split(":");
    const f=t.findings.find(x=>x.id===id);f.status=s;audit(t,`Finding "${f.title}" marked ${s} by operator.`);renderAll();toast(`Marked ${s}: ${f.title}`)});
  box.querySelectorAll("[data-retest]").forEach(b=>b.onclick=()=>retestFinding(t,b.dataset.retest));
}
async function retestFinding(t,id){
  const f=t.findings.find(x=>x.id===id);if(!f)return;
  toast("Retesting: "+f.title);
  if(f.source==="real check"&&/SPF|DMARC/.test(f.title)){
    try{
      const name=f.title.includes("DMARC")?"_dmarc."+t.target:t.target;
      const data=await doh(name,"TXT");
      const rec=(data.Answer||[]).map(a=>a.data).join(" | ");
      const fixed=/v=(spf1|dmarc1)/i.test(rec);
      f.status=fixed?"fixed":"verified";
      f.evidence={req:`DoH TXT retest: ${name}`,res:rec||"(no TXT answers)"};
      addTraffic(t,`GET dns.google/resolve?name=${name}&type=TXT (retest)`,rec||"No records","real check");
    }catch(e){f.status="verified";logEv(t,`Retest check failed in browser (${e.message}) — kept verified, verify server-side.`)}
  }else{
    const r=rng(t.seed+hashSeed(f.id)+t.step)();
    f.status=r<0.3?"fixed":"verified";
    logEv(t,`Retest (lab) ${f.title}: ${f.status==="fixed"?"no longer reproduced — marked fixed":"still reproduced — marked verified"}.`);
  }
  audit(t,`Retest: "${f.title}" → ${f.status}.`);renderAll();toast(`Retest result: ${f.status}`);
}
function renderApprovals(){
  const t=task();if(!t)return;
  const pend=t.approvals.filter(a=>a.status==="pending");
  $("#approvals-list").innerHTML=pend.length?pend.map(a=>`
    <div class="approval"><div class="mono small dim">${a.ts} · worker ${esc(a.worker)}</div>
      <h3>${esc(a.title)}</h3><p>${esc(a.reason)}</p>
      <div class="finding-actions">
        <button class="btn small solid" data-approve="${a.id}">✓ Stamp — approve</button>
        <button class="btn small danger-ghost" data-deny="${a.id}">✕ Deny</button>
      </div></div>`).join("")
    :`<div class="empty">Nothing waiting. Risky intents in ask-me mode will pause here for your stamp.</div>`;
  $$("[data-approve]").forEach(b=>b.onclick=()=>decideApproval(t,b.dataset.approve,true));
  $$("[data-deny]").forEach(b=>b.onclick=()=>decideApproval(t,b.dataset.deny,false));
  $("#audit-list").innerHTML=t.audit.length?t.audit.map(a=>`<div><span class="dim">${a.ts}</span> ${esc(a.msg)}</div>`).join(""):`<div class="dim">No audit entries.</div>`;
}
function decideApproval(t,id,ok){
  const a=t.approvals.find(x=>x.id===id);if(!a)return;
  a.status=ok?"approved":"denied";
  const intent=t.intents.find(i=>i.id===a.intentId);
  if(intent)intent.status=ok?"approved":"denied";
  audit(t,`Operator ${ok?"APPROVED":"DENIED"}: ${a.title}.`);
  logEv(t,`${ok?"✓ Approved":"✕ Denied"}: ${a.title}`);
  t.status="paused";renderAll();
  if(ok){toast("Approved — trail resuming.");startEngine()}
  else toast("Denied — planner will route around it. Press Run to continue.");
}
function renderTraffic(){
  const t=task();if(!t)return;
  $("#traffic-table").innerHTML=t.traffic.length?`<table class="traffic"><thead><tr><th>Time</th><th>Source</th><th>Request</th><th>Response</th></tr></thead><tbody>${
    t.traffic.map(tr=>`<tr class="row" data-traffic="${tr.id}"><td>${tr.ts}</td><td>${esc(tr.source)}</td><td>${esc(tr.req.split("\n")[0].slice(0,64))}</td><td>${esc(tr.res.split("\n")[0].slice(0,64))}</td></tr>`).join("")
  }</tbody></table>`:`<div class="empty">No traffic captured yet — run the engine or real checks.</div>`;
  $$("[data-traffic]").forEach(r=>r.onclick=()=>{selectedTraffic=r.dataset.traffic;renderTrafficDetail(t)});
  renderTrafficDetail(t);
}
function renderTrafficDetail(t){
  const tr=t.traffic.find(x=>x.id===selectedTraffic)||t.traffic[0];
  $("#traffic-detail").innerHTML=tr?`<div class="receipt-head">CAPTURED PAIR · ${tr.ts} · ${esc(tr.source.toUpperCase())}</div>
    <h4 class="mono small dim">REQUEST</h4><pre class="evidence">${esc(tr.req)}</pre>
    <h4 class="mono small dim">RESPONSE</h4><pre class="evidence">${esc(tr.res)}</pre>`
    :`<div class="receipt-head">CAPTURED PAIR</div><p class="dim">Select a row to inspect its request/response pair.</p>`;
}
function reportMarkdown(t){
  const lines=[`# SSK ProofTrail report — ${t.target}`,"",
   `**Goal:** ${t.goal}`,`**Status:** ${t.status} · **Coverage:** ${coverage(t)}% (${t.assets.filter(a=>a.tested).length}/${t.assets.length} assets)`,
   `**Budget:** step ${t.step}/${t.maxSteps} · tokens ${t.tokensUsed}/${t.maxTokens} · noise ${t.noise}/100`,
   `**Scope:** ${t.scope.allowed||t.target+" only"} · **Deny:** ${t.scope.deny||"none"} · authorization confirmed by operator`,"",
   `> Lab engine findings are simulated execution of the real workflow. Real-check findings come from live passive checks in the browser. Verify before acting.`,"",
   `## Findings (${t.findings.length})`,""];
  SEVS.forEach(s=>t.findings.filter(f=>f.severity===s).forEach(f=>{
    lines.push(`### [${f.severity.toUpperCase()} ${f.score.toFixed(1)}] ${f.title}`,"",
      `- Asset: ${f.asset} · Status: ${f.status} · Source: ${f.source} · Seen: ${f.seen||1}×`,
      `- Why: ${f.why}`,`- Fix: ${f.fix}`,"","Request:","```",f.evidence.req,"```","Response:","```",f.evidence.res,"```","");
  }));
  lines.push(`## Facts (${t.facts.length})`,"",...t.facts.map(f=>`- ${f.text}`),"",
    `## Intents (${t.intents.length})`,"",...t.intents.map(i=>`- [${i.status}] ${i.title} (${i.worker})`),"",
    `## Audit trail`,"",...[...t.audit].reverse().map(a=>`- ${a.ts} ${a.msg}`),"",
    `---`,`Generated by SSK ProofTrail · Suguru Sanjeeva Kumar · https://www.ssksanjeevakumar.in`);
  return lines.join("\n");
}
function renderReport(){const t=task();if(t)$("#report-preview").textContent=reportMarkdown(t)}
function download(name,content,type){
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([content],{type}));a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}

/* ---------- wiring ---------- */
$$(".tab").forEach(b=>b.onclick=()=>setView(b.dataset.view));
$("#btn-run").onclick=()=>{const t=task();if(!t)return;
  if(t.status==="running"){stopEngine();audit(t,"Engine paused by operator.");renderAll()}
  else startEngine()};
$("#btn-step").onclick=()=>{const t=task();if(t){stopEngine();engineStep(t)}};
$("#btn-realchecks").onclick=()=>runRealChecks(task());
$("#btn-delete-task").onclick=()=>{const t=task();if(!t)return;
  if(!confirm(`Delete task "${t.goal}" and all its receipts?`))return;
  stopEngine();state.tasks=state.tasks.filter(x=>x.id!==t.id);
  state.activeTaskId=state.tasks[0]?.id||null;selectedNode=null;setView("dashboard");toast("Task deleted.")};
$("#btn-theme").onclick=()=>{state.theme=state.theme==="ink"?"paper":"ink";
  document.documentElement.dataset.theme=state.theme;save();toast("Theme: "+state.theme)};
["find-search","find-sev","find-status","find-sort"].forEach(id=>$("#"+id).addEventListener("input",renderFindings));
$("#btn-export-md").onclick=()=>{const t=task();download(`prooftrail-${t.target}.md`,reportMarkdown(t),"text/markdown");toast("Markdown report downloaded.")};
$("#btn-export-json").onclick=()=>{const t=task();download(`prooftrail-${t.target}.json`,JSON.stringify(t,null,2),"application/json");toast("JSON report downloaded.")};
$("#btn-copy-summary").onclick=async()=>{const t=task();
  const s=`SSK ProofTrail — ${t.target}: ${t.findings.length} findings (${SEVS.map(x=>x+" "+t.findings.filter(f=>f.severity===x).length).join(", ")}), coverage ${coverage(t)}%, status ${t.status}. Every finding keeps its receipt.`;
  try{await navigator.clipboard.writeText(s);toast("Summary copied.")}catch(e){toast(s)}};

/* new task modal + authorization gate */
const modal=$("#modal-backdrop");
function openModal(){modal.hidden=false;$("#task-form").goal.focus()}
function closeModal(){modal.hidden=true;$("#form-error").textContent=""}
$("#btn-new").onclick=openModal;
$("#btn-cancel-task").onclick=closeModal;
modal.addEventListener("click",e=>{if(e.target===modal)closeModal()});
$("#task-form").addEventListener("submit",e=>{
  e.preventDefault();
  const fd=new FormData(e.target);
  const goal=String(fd.get("goal")||"").trim();
  let target=String(fd.get("target")||"").trim().toLowerCase().replace(/^https?:\/\//,"").replace(/\/.*$/,"");
  const err=$("#form-error");
  if(!goal){err.textContent="✕ Goal is required — what should the planner prove?";return}
  if(!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(target)){err.textContent="✕ Enter a valid target domain, e.g. example.com";return}
  if(!fd.get("confirmed")){err.textContent="✕ Authorization gate: confirm you own this target or have written permission. ProofTrail will not run without it.";return}
  const t=newTask({goal,target,intensity:fd.get("intensity"),approvalMode:fd.get("approvalMode"),
    maxSteps:Math.max(4,Number(fd.get("maxSteps"))||24),maxTokens:Math.max(1000,Number(fd.get("maxTokens"))||60000),
    allowed:String(fd.get("allowed")||"").trim(),deny:String(fd.get("deny")||"").trim()});
  state.tasks.unshift(t);state.activeTaskId=t.id;selectedNode=null;
  closeModal();e.target.reset();setView("trail");
  toast("Task stamped & created. Running real passive checks…");
  runRealChecks(t);
});

/* command palette */
const palette=$("#palette-backdrop"),palInput=$("#palette-input");
function paletteItems(q){
  const items=[];
  ["dashboard","trail","assets","findings","approvals","traffic","report"].forEach(v=>items.push({kind:"view",label:"Go to "+v,run:()=>setView(v)}));
  items.push({kind:"action",label:"New task (authorization gate)",run:openModal});
  items.push({kind:"action",label:"Run / pause engine",run:()=>$("#btn-run").click()});
  items.push({kind:"action",label:"Run real passive checks",run:()=>runRealChecks(task())});
  items.push({kind:"action",label:"Export Markdown report",run:()=>$("#btn-export-md").click()});
  items.push({kind:"action",label:"Toggle theme",run:()=>$("#btn-theme").click()});
  state.tasks.forEach(t=>items.push({kind:"task",label:t.goal+" — "+t.target,run:()=>{state.activeTaskId=t.id;setView("trail")}}));
  const t=task();if(t)t.findings.forEach(f=>items.push({kind:f.severity,label:f.title,run:()=>{setView("findings");
    setTimeout(()=>document.getElementById(f.id)?.scrollIntoView({behavior:"smooth",block:"center"}),80)}}));
  return items.filter(i=>!q||i.label.toLowerCase().includes(q.toLowerCase())).slice(0,12);
}
function renderPalette(){
  const items=paletteItems(palInput.value);
  $("#palette-results").innerHTML=items.length?items.map((i,n)=>
    `<button class="palette-item ${n===0?"sel":""}" data-pal="${n}"><span>${esc(i.label)}</span><span class="p-kind">${esc(i.kind)}</span></button>`).join("")
    :`<div class="empty">No matches.</div>`;
  $$("[data-pal]").forEach(b=>b.onclick=()=>{closePalette();items[Number(b.dataset.pal)].run()});
  palInput._items=items;
}
function openPalette(){palette.hidden=false;palInput.value="";renderPalette();palInput.focus()}
function closePalette(){palette.hidden=true}
$("#btn-palette").onclick=openPalette;
palInput.addEventListener("input",renderPalette);
palInput.addEventListener("keydown",e=>{if(e.key==="Enter"&&palInput._items?.[0]){closePalette();palInput._items[0].run()}});
palette.addEventListener("click",e=>{if(e.target===palette)closePalette()});

/* keyboard shortcuts */
document.addEventListener("keydown",e=>{
  const typing=/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName||"");
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){e.preventDefault();palette.hidden?openPalette():closePalette();return}
  if(e.key==="Escape"){closePalette();closeModal();return}
  if(typing)return;
  const views=["dashboard","trail","assets","findings","approvals","traffic","report"];
  if(e.key>="1"&&e.key<="7")setView(views[Number(e.key)-1]);
  else if(e.key.toLowerCase()==="n")openModal();
  else if(e.key.toLowerCase()==="r")$("#btn-run").click();
  else if(e.key==="/"){e.preventDefault();setView("findings");$("#find-search").focus()}
  else if(e.key==="?")toast("Shortcuts: N new task · R run/pause · / search findings · 1–7 views · Ctrl+K commands · Esc close");
});
setView(state.view&&state.view!=="dashboard"?"dashboard":(state.view||"dashboard"));
