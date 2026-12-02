const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('vps/static/xray-core-manager.html','utf8');
const scripts = [...html.matchAll(/<script>([\s\S]+?)<\/script>/g)].map(match=>match[1]);
const now = 1_795_824_000;
const router = (id,group_id) => ({
  id, name: id.toUpperCase(), group_id, last_seen: now, busy: false,
  inventory: { version: '26.10.21', openwrt_arch: 'x86_64', transport: 'ws',
    retained_rollbacks: [{ version: 'v26.9.1', digest: 'a'.repeat(64) }] },
});
const routers = [router('one','lab'),router('two','lab'),router('three','remote')];
const groups = [{ id:'lab',name:'Lab' },{ id:'remote',name:'Remote' }];
const storage = new Map();
let campaign = null, lostPost = false;

function renderPage(){
  class Element {
    constructor(){
      this.children=[];this.value='';this.textContent='';this.dataset={};this.hidden=false;
    }
    get options(){return this.children}
    append(...nodes){this.children.push(...nodes)}
    replaceChildren(...nodes){this.children=nodes;this.value=nodes[0]?.value??''}
    addEventListener(event,callback){this[event+'Listener']=callback}
  }
  const nodes={};
  const node=id=>nodes[id]??=new Element();
  Object.assign(node('fleetBatch'),{value:'5'});
  Object.assign(node('fleetParallel'),{value:'2'});
  Object.assign(node('fleetAction'),{value:'upgrade'});
  const calls=[], confirmations=[];
  const context={
    document: {
      body:{dataset:{csrf:'',routerCoreCsrf:'fixture-csrf'}},
      documentElement:{dataset:{}},getElementById:node,
      createElement:()=>new Element(),querySelectorAll:()=>[],
    },
    Option: function Option(text,value){Object.assign(this,{text,value})},
    localStorage:{
      getItem:k=>storage.get(k),
      setItem:(k,v)=>storage.set(k,v),
      removeItem:k=>storage.delete(k),
    },
    performance, AbortController, URLSearchParams, navigator:{language:'en'},
    crypto:require('node:crypto').webcrypto, setTimeout, clearTimeout,
    setInterval(callback){context.poll=callback},
    confirm(prompt){confirmations.push(prompt);return true},
    async fetch(path,options){
      calls.push({path,options});
      const reply=doc=>({ok:true,json:async()=>({ok:true,...doc})});
      if(options.method==='POST'){
        const payload=JSON.parse(options.body);
        assert.equal(options.headers['X-Unified-Xray-CSRF'],'fixture-csrf');
        if(path.endsWith('/catalog')){
          assert.deepEqual(payload.router_ids,['one','two']);
          return reply({releases:[{version:'v26.11.1',testing:false,published_at:'2026-11-28T00:00:00Z'}]});
        }
        if(path.endsWith('/stop')){
          assert.deepEqual(payload,{id:campaign.id,confirmed:true});
          campaign.state='stopping';
        }else{
          assert.deepEqual(payload.router_ids,['one','two']);
          campaign={id:payload.id,created:now,state:'running',plan:payload,reason:''};
          if(lostPost){
            lostPost=false;
            throw Error('lost HTTP response');
          }
        }
        return reply({id:campaign.id});
      }
      if(path.includes('?id=')){
        const state=campaign.state==='stopping'?'rolled_back':'trial';
        return reply({campaign,members:[{router_id:'one',name:'ONE',wave:0,state,
          reason:state==='rolled_back'?'Router restored the previous core':''}]});
      }
      assert.equal(path,'/api/router-core/campaigns');
      return reply({campaigns:campaign?[campaign]:[],routers,groups,request_time_ms:now*1000});
    },
  };
  vm.createContext(context);
  for(const script of scripts)vm.runInContext(script,context);
  return {node,calls,confirmations,poll:()=>context.poll()};
}

const tick = () => new Promise(resolve=>setImmediate(resolve));

(async()=>{
  const page=renderPage(),{node}=page;
  await tick();
  assert.equal(node('fleetCore').hidden,false);
  assert.match(node('fleetRouters').children[0].children[1].textContent,/ONE.*v26\.10\.21/);
  assert.equal(node('fleetSubmit').disabled,true);
  node('fleetGroup').value='lab';
  node('fleetGroup').onchange();
  node('fleetGroupToggle').onclick();
  assert.deepEqual(node('fleetRouters').children.map(row=>row.children[0].checked),[true,true,false]);
  await node('fleetCatalog').onclick();
  assert.match(node('fleetVersion').options[1].text,/v26\.11\.1.*Stable/);
  node('fleetVersion').value='v26.11.1';
  node('fleetVersion').onchange();
  assert.equal(node('fleetSubmit').disabled,false);
  lostPost=true;
  node('fleetCoreForm').onsubmit({preventDefault(){}});
  await tick();
  assert.match(page.confirmations[0],/Devices selected 2/);
  assert.equal(node('fleetHistory').value,campaign.id);
  assert.match(node('fleetResults').children[0].textContent,/Canary.*Trial/);
  assert.equal(storage.size,0);
  assert.equal(page.calls.filter(call=>call.path.endsWith('campaigns')&&call.options.method==='POST').length,1);
  const reload=renderPage();
  await tick();
  assert.equal(reload.node('fleetHistory').value,campaign.id);
  assert.equal(reload.calls.some(call=>call.options.method==='POST'),false);
  await reload.node('fleetStop').onclick();
  await tick();
  assert.match(reload.confirmations[0],/Claimed operations will finish/);
  assert.match(reload.node('fleetResults').children[0].textContent,/Rolled back.*restored the previous core/);
  assert.equal(reload.node('fleetStop').disabled,true);
})().catch(error=>{console.error(error);process.exitCode=1});
