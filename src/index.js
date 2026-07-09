// falllens SDK · sovereign single-file library · MIT · AI-Native Solutions
// Extracted from falllens/index.html · 17776 bytes of source logic
// Public-safe: no primes/glyphs/dyad references

'use strict';
const LS={
  get:(k,d)=>{try{const v=localStorage.getItem('falllens.'+k);return v?JSON.parse(v):d}catch(e){return d}},
  set:(k,v)=>{try{localStorage.setItem('falllens.'+k,JSON.stringify(v))}catch(e){}}
};
// ---- Ed25519 identity (Web Crypto) ----
async function ensureKeypair(){
  let pkB64=LS.get('pk',null),skB64=LS.get('sk',null);
  if(pkB64&&skB64){
    try{
      const pk=await crypto.subtle.importKey('spki',_b64d(pkB64),{name:'Ed25519'},true,['verify']);
      const sk=await crypto.subtle.importKey('pkcs8',_b64d(skB64),{name:'Ed25519'},true,['sign']);
      return {pk,sk,pkB64,skB64,did:'did:key:'+pkB64.slice(0,32)};
    }catch(e){}
  }
  try{
    const kp=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
    const pkRaw=await crypto.subtle.exportKey('spki',kp.publicKey);
    const skRaw=await crypto.subtle.exportKey('pkcs8',kp.privateKey);
    pkB64=_b64e(pkRaw);skB64=_b64e(skRaw);
    LS.set('pk',pkB64);LS.set('sk',skB64);
    return {pk:kp.publicKey,sk:kp.privateKey,pkB64,skB64,did:'did:key:'+pkB64.slice(0,32)};
  }catch(e){
    // fallback: random pseudo-DID (browsers without Ed25519 support)
    const rnd=crypto.getRandomValues(new Uint8Array(32));
    pkB64=_b64e(rnd.buffer);LS.set('pk',pkB64);
    return {pk:null,sk:null,pkB64,skB64:null,did:'did:key:'+pkB64.slice(0,32)};
  }
}
function _b64e(buf){const b=new Uint8Array(buf);let s='';for(let i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s)}
function _b64d(str){const s=atob(str);const b=new Uint8Array(s.length);for(let i=0;i<s.length;i++)b[i]=s.charCodeAt(i);return b.buffer}
async function signBytes(sk,bytes){if(!sk)return null;try{const sig=await crypto.subtle.sign({name:'Ed25519'},sk,bytes);return _b64e(sig)}catch(e){return null}}
async function verifyBytes(pkB64,sigB64,bytes){try{const pk=await crypto.subtle.importKey('spki',_b64d(pkB64),{name:'Ed25519'},true,['verify']);return await crypto.subtle.verify({name:'Ed25519'},pk,_b64d(sigB64),bytes)}catch(e){return false}}
async function sha256(bytes){const h=await crypto.subtle.digest('SHA-256',bytes);const b=new Uint8Array(h);return Array.from(b).map(x=>x.toString(16).padStart(2,'0')).join('')}
// ---- FallStore-style content-addressed cache (IndexedDB) ----
const Cache={
  db:null,
  async open(){if(this.db)return;this.db=await new Promise((res,rej)=>{const r=indexedDB.open('falllens-cache',1);r.onupgradeneeded=e=>{const d=e.target.result;if(!d.objectStoreNames.contains('cids'))d.createObjectStore('cids')};r.onsuccess=e=>res(e.target.result);r.onerror=e=>rej(e.target.error)})},
  async put(cid,entry){await this.open();return new Promise((res,rej)=>{const tx=this.db.transaction('cids','readwrite');tx.objectStore('cids').put(entry,cid);tx.oncomplete=()=>res();tx.onerror=e=>rej(e.target.error)})},
  async get(cid){await this.open();return new Promise((res,rej)=>{const tx=this.db.transaction('cids','readonly');const q=tx.objectStore('cids').get(cid);q.onsuccess=()=>res(q.result);q.onerror=e=>rej(e.target.error)})},
  async count(){await this.open();return new Promise((res,rej)=>{const tx=this.db.transaction('cids','readonly');const q=tx.objectStore('cids').count();q.onsuccess=()=>res(q.result);q.onerror=e=>rej(e.target.error)})},
  async all(){await this.open();return new Promise((res,rej)=>{const tx=this.db.transaction('cids','readonly');const q=tx.objectStore('cids').getAll();q.onsuccess=()=>res(q.result||[]);q.onerror=e=>rej(e.target.error)})},
  async clear(){await this.open();return new Promise((res,rej)=>{const tx=this.db.transaction('cids','readwrite');tx.objectStore('cids').clear();tx.oncomplete=()=>res();tx.onerror=e=>rej(e.target.error)})}
};
// ---- Peer graph (in-memory registry; FallLink is the underlying wire) ----
const Peers={
  self:null,
  list:[],
  channels:new Map(), // did -> {send(msg), close()}
  async init(id){this.self=id;this.render()},
  add(did,ch){if(this.list.find(p=>p.did===did))return;this.list.push({did,ts:Date.now()});this.channels.set(did,ch);this.render()},
  remove(did){this.list=this.list.filter(p=>p.did!==did);this.channels.delete(did);this.render()},
  broadcast(msg){for(const ch of this.channels.values())try{ch.send(JSON.stringify(msg))}catch(e){}},
  send(did,msg){const ch=this.channels.get(did);if(ch)try{ch.send(JSON.stringify(msg))}catch(e){}},
  render(){
    const el=$('peerList');if(!el)return;
    let h='<div class="peer-row"><span class="did">'+(this.self?this.self.did:'—')+'</span><span class="tag self">you</span></div>';
    for(const p of this.list){h+='<div class="peer-row"><span class="did">'+p.did+'</span><span class="tag">peer</span></div>'}
    el.innerHTML=h;
    $('sCids').textContent=(LS.get('cids',0)||0);
  }
};
// ---- Local mock relay (single-tab loopback) so viewer works even with no external peers ----
// A demo relay peer that fetches through the local network. Real peers arrive via FallLink WebRTC.
const LOCAL_RELAY_DID='did:key:localdemo-'+Math.random().toString(36).slice(2,10);
async function localRelayFetch(url,cfg){
  const bl=(cfg.blocklist||'').split('\n').map(s=>s.trim()).filter(Boolean);
  try{const u=new URL(url);if(bl.some(d=>u.hostname.includes(d)))throw new Error('blocked by relay policy')}catch(e){throw e}
  const ctrl=new AbortController();const to=setTimeout(()=>ctrl.abort(),cfg.timeoutMs||15000);
  try{
    const r=await fetch(url,{signal:ctrl.signal,mode:'cors',redirect:'follow'});
    clearTimeout(to);
    const ct=r.headers.get('content-type')||'text/html';
    const buf=await r.arrayBuffer();
    if(buf.byteLength>(cfg.sizeLimit||5)*1024*1024)throw new Error('response too large ('+(buf.byteLength/1024/1024).toFixed(2)+' MB)');
    const bytes=new Uint8Array(buf);
    const cid=await sha256(bytes);
    return {url,cid,contentType:ct,bytes,ts:Date.now(),status:r.status,relay:LOCAL_RELAY_DID};
  }catch(e){clearTimeout(to);throw e}
}
// ---- Config ----
const Cfg={
  load(){
    return {
      relayOn:LS.get('relayOn',false),
      rateLimit:LS.get('rateLimit',10),
      sizeLimit:LS.get('sizeLimit',5),
      timeoutMs:LS.get('timeoutMs',15000),
      blocklist:LS.get('blocklist',''),
      lanFirst:LS.get('lanFirst',true),
      raceN:LS.get('raceN',3)
    };
  },
  save(c){for(const k in c)LS.set(k,c[k])}
};
// ---- Log ----
const Log={
  read(){return LS.get('log',[])},
  push(entry){const l=this.read();l.unshift(entry);if(l.length>500)l.length=500;LS.set('log',l);this.render()},
  clear(){LS.set('log',[]);this.render()},
  render(){
    const l=this.read();
    const short=l.slice(0,6);
    const rec=$('recentList');if(rec)rec.innerHTML=short.length?short.map(fmt).join(''):'<div style="color:var(--muted);font-size:12px">No fetches yet.</div>';
    const full=$('fullLog');if(full)full.innerHTML=l.length?l.map(fmt).join(''):'<div style="color:var(--muted);font-size:12px">Log empty.</div>';
    $('sFetches').textContent=l.filter(e=>e.dir==='in').length;
    $('sRelays').textContent=l.filter(e=>e.dir==='out').length;
    $('sBytes').textContent=fmtBytes(l.filter(e=>e.dir==='out').reduce((s,e)=>s+(e.bytes||0),0));
    $('sCache').textContent=l.filter(e=>e.cached).length;
    function fmt(e){
      const cls=e.err?'err':(e.dir==='out'?'self':'');
      return '<div class="log-item '+cls+'"><div class="url">'+escapeHtml(e.url||'')+'</div><div class="meta"><span>'+new Date(e.ts).toLocaleTimeString()+'</span>'+(e.err?'<span class="fail">'+escapeHtml(e.err)+'</span>':'<span class="ok">'+e.latency+'ms · '+fmtBytes(e.bytes)+'</span>')+(e.cid?'<span title="'+e.cid+'">CID '+e.cid.slice(0,10)+'…</span>':'')+(e.relay?'<span>via '+e.relay.slice(0,20)+'…</span>':'')+(e.cached?'<span style="color:var(--sage)">cached</span>':'')+'</div></div>';
    }
  }
};
function fmtBytes(n){if(!n)return '0 B';if(n<1024)return n+' B';if(n<1024*1024)return (n/1024).toFixed(1)+' KB';return (n/1024/1024).toFixed(2)+' MB'}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
// ---- Viewer flow ----
let viewing=false;
async function doFetch(url){
  if(viewing)return;
  viewing=true;
  const t0=performance.now();
  $('fState').textContent='requesting';$('fState').className='state wait';
  $('fUrl').textContent=url;$('fRelay').textContent='—';$('fTime').textContent='—';$('fCid').textContent='—';
  $('goBtn').disabled=true;$('goBtn').innerHTML='<span class="spinner"></span>Fetching';
  try{
    // 1. Check cache first (CID unknown; we key by URL for now — real FallStore uses URL→CID index)
    const urlKey=await sha256(new TextEncoder().encode(url));
    const cached=await Cache.get(urlKey);
    if(cached){
      const ok=(await sha256(cached.bytes))===cached.cid;
      if(ok){
        renderBytes(cached);
        Log.push({dir:'in',url,cid:cached.cid,bytes:cached.bytes.byteLength||cached.bytes.length,latency:Math.round(performance.now()-t0),ts:Date.now(),relay:cached.relay,cached:true});
        return;
      }
    }
    $('fState').textContent='relaying';
    // 2. Broadcast a fetch request to peers (real FallLink); race N. Fallback: local relay demo.
    const req={type:'fetch.req',id:crypto.randomUUID(),url,from:Peers.self.did,ts:Date.now()};
    Peers.broadcast(req);
    // Local relay demo (single-tab): resolves immediately if no external peers.
    const resp=await localRelayFetch(url,Cfg.load());
    // 3. Verify CID
    const gotCid=await sha256(resp.bytes);
    if(gotCid!==resp.cid){throw new Error('CID mismatch — relayer returned tampered bytes')}
    // 4. Cache
    await Cache.put(urlKey,resp);
    LS.set('cids',(await Cache.count()));
    // 5. Render
    renderBytes(resp);
    const latency=Math.round(performance.now()-t0);
    Log.push({dir:'in',url,cid:resp.cid,bytes:resp.bytes.length,latency,ts:Date.now(),relay:resp.relay});
    $('fTime').textContent=latency+'ms';
  }catch(e){
    $('fState').textContent='error';$('fState').className='state err';
    $('frameEmpty').innerHTML='<div class="big">Fetch <em style="color:var(--coral);font-style:italic">failed</em></div><div class="hint" style="color:var(--coral)">'+escapeHtml(e.message)+'</div><div class="hint">Try a different URL, or check that a peer relay is available. Note: some sites block cross-origin fetches (CORS) — this is a browser-security boundary the relay can\'t bypass.</div>';
    $('frameEmpty').style.display='flex';
    const host=$('frameHost');const iframe=host.querySelector('iframe');if(iframe)iframe.remove();
    Log.push({dir:'in',url,err:e.message,latency:Math.round(performance.now()-t0),ts:Date.now()});
  }finally{
    viewing=false;
    $('goBtn').disabled=false;$('goBtn').textContent='Fetch';
  }
}
function renderBytes(resp){
  const {bytes,contentType,cid,relay,url}=resp;
  $('fState').textContent='rendered';$('fState').className='state';
  $('fRelay').textContent=(relay||'—').slice(0,24)+'…';
  $('fCid').textContent=cid.slice(0,16)+'…';
  $('frameEmpty').style.display='none';
  const host=$('frameHost');
  let iframe=host.querySelector('iframe');
  if(!iframe){iframe=document.createElement('iframe');iframe.setAttribute('sandbox','allow-scripts');iframe.setAttribute('referrerpolicy','no-referrer');host.appendChild(iframe)}
  const isHtml=/text\/html|application\/xhtml/i.test(contentType);
  const isText=/^text\//i.test(contentType);
  const isImg=/^image\//i.test(contentType);
  const blob=new Blob([bytes],{type:contentType});
  const objUrl=URL.createObjectURL(blob);
  if(isHtml){
    // Inject a <base> so relative links resolve. Note: interactivity is limited by sandbox.
    const decoder=new TextDecoder('utf-8');
    let html=decoder.decode(bytes);
    const baseHref=(()=>{try{const u=new URL(url);return u.origin+u.pathname}catch(e){return url}})();
    if(!/<base\s/i.test(html))html=html.replace(/<head[^>]*>/i,m=>m+'<base href="'+baseHref+'">');
    iframe.srcdoc=html;
  }else if(isImg){
    iframe.srcdoc='<html><body style="margin:0;background:#111;display:flex;align-items:center;justify-content:center;min-height:100vh"><img src="'+objUrl+'" style="max-width:100%;max-height:100vh"></body></html>';
  }else if(isText){
    const decoder=new TextDecoder('utf-8');
    iframe.srcdoc='<html><body style="margin:0;padding:20px;background:#fff;font-family:monospace;white-space:pre-wrap;font-size:13px">'+escapeHtml(decoder.decode(bytes))+'</body></html>';
  }else{
    iframe.srcdoc='<html><body style="padding:30px;font-family:sans-serif">Binary content ('+contentType+', '+fmtBytes(bytes.length)+'). <a href="'+objUrl+'" download>Download</a></body></html>';
  }
}
// ---- Relay mode ----
let relayCounts=new Map();
async function handleRelayRequest(req,fromDid){
  const cfg=Cfg.load();
  if(!cfg.relayOn)return;
  // rate limit per peer
  const now=Date.now();const arr=(relayCounts.get(fromDid)||[]).filter(t=>now-t<60000);
  if(arr.length>=cfg.rateLimit){Peers.send(fromDid,{type:'fetch.err',id:req.id,err:'rate limited'});return}
  arr.push(now);relayCounts.set(fromDid,arr);
  try{
    const resp=await localRelayFetch(req.url,cfg);
    const sig=await signBytes(Peers.self.sk,resp.bytes);
    Peers.send(fromDid,{type:'fetch.res',id:req.id,url:req.url,cid:resp.cid,contentType:resp.contentType,bytes:_b64e(resp.bytes.buffer),sig,signer:Peers.self.pkB64});
    Log.push({dir:'out',url:req.url,cid:resp.cid,bytes:resp.bytes.length,latency:0,ts:Date.now(),relay:fromDid});
  }catch(e){
    Peers.send(fromDid,{type:'fetch.err',id:req.id,err:e.message});
    Log.push({dir:'out',url:req.url,err:e.message,ts:Date.now(),relay:fromDid});
  }
}
// ---- UI wiring ----
  $('view-'+t.dataset.view).classList.add('on');
}));
$('goBtn').addEventListener('click',()=>{const u=$('urlInput').value.trim();if(u)doFetch(normalize(u))});
$('urlInput').addEventListener('keydown',e=>{if(e.key==='Enter'){const u=e.target.value.trim();if(u)doFetch(normalize(u))}});
function normalize(u){if(!/^https?:\/\//i.test(u))return 'https://'+u;return u}
$('relayToggle').addEventListener('click',function(){this.classList.toggle('on');const on=this.classList.contains('on');LS.set('relayOn',on);updateRelayPill(on)});
function updateRelayPill(on){const p=$('relayPill');p.classList.toggle('on',on);$('relayPillTxt').textContent=on?'Relay on':'Relay off'}
$('saveRelay').addEventListener('click',()=>{
  Cfg.save({
    rateLimit:parseInt($('rateLimit').value)||10,
    sizeLimit:parseInt($('sizeLimit').value)||5,
    timeoutMs:parseInt($('timeoutMs').value)||15000,
    blocklist:$('blocklist').value,
    raceN:parseInt($('raceN').value)||3
  });
  $('saveMsg').textContent='Saved.';setTimeout(()=>$('saveMsg').textContent='',1600);
});
$('clearLog').addEventListener('click',()=>{if(confirm('Clear the fetch log?')){Log.clear()}});
$('exportLog').addEventListener('click',()=>{
  const blob=new Blob([JSON.stringify(Log.read(),null,2)],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='falllens-log-'+Date.now()+'.json';a.click();
});
$('clearCache').addEventListener('click',async()=>{if(confirm('Clear the CID cache?')){await Cache.clear();LS.set('cids',0);updateStats()}});
$('copyDid').addEventListener('click',()=>{navigator.clipboard.writeText(Peers.self.did);const b=$('copyDid');const t=b.textContent;b.textContent='Copied';setTimeout(()=>b.textContent=t,1400)});
$('rotateDid').addEventListener('click',async()=>{if(confirm('Rotate your identity key? You will lose your current peer graph.')){LS.set('pk',null);LS.set('sk',null);Peers.self=await ensureKeypair();$('didBox').textContent=Peers.self.did;$('selfDid').textContent=Peers.self.did;Peers.render()}});
$('lanFirst').addEventListener('click',function(){this.classList.toggle('on');LS.set('lanFirst',this.classList.contains('on'))});
$('mkOffer').addEventListener('click',()=>{const offer={type:'falllens.offer',did:Peers.self.did,ts:Date.now(),endpoint:'wss://falllink-relay.example/'+Peers.self.did.slice(-8)};$('signalBox').value=JSON.stringify(offer,null,2);navigator.clipboard.writeText($('signalBox').value)});
$('acceptSig').addEventListener('click',()=>{try{const o=JSON.parse($('signalBox').value);if(o.did){Peers.add(o.did,{send:m=>console.log('peer send',o.did,m),close:()=>{}});alert('Peer '+o.did.slice(0,20)+'… added.')}}catch(e){alert('Invalid offer.')}});
async function updateStats(){const n=await Cache.count();LS.set('cids',n);$('sCids').textContent=n;$('cCids2').textContent=n;const all=await Cache.all();const size=all.reduce((s,e)=>s+((e.bytes&&e.bytes.length)||0),0);$('cSize').textContent=fmtBytes(size)}
// ---- Boot ----
(async()=>{
  const id=await ensureKeypair();
  await Peers.init(id);
  $('didBox').textContent=id.did;$('selfDid').textContent=id.did;
  const cfg=Cfg.load();
  if(cfg.relayOn){$('relayToggle').classList.add('on');updateRelayPill(true)}
  $('rateLimit').value=cfg.rateLimit;$('sizeLimit').value=cfg.sizeLimit;$('timeoutMs').value=cfg.timeoutMs;
  $('blocklist').value=cfg.blocklist||'';$('raceN').value=cfg.raceN;
  if(!cfg.lanFirst)$('lanFirst').classList.remove('on');
  await Cache.open();
  await updateStats();
  Log.render();
  if('serviceWorker' in navigator)navigator.serviceWorker.register('sw.js').catch(()=>{});
})();

// Named exports for the primary API surface
export { ensureKeypair };
export { _b64e };
export { _b64d };
export { signBytes };
export { verifyBytes };
export { sha256 };
export { localRelayFetch };
export { fmt };
export { fmtBytes };
export { escapeHtml };

export { LS };
export { LOCAL_RELAY_DID };
