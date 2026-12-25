// Execute the actual deletion branch of the dashboard's inline event handler.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../vps/owrt-remote-hub.py'), 'utf8');
const anchor = '  const id = ev.target?.dataset?.delete;';
const start = source.indexOf(anchor);
assert(start >= 0);
assert.equal(source.lastIndexOf(anchor), start);
const end = source.indexOf('\n}});', start);
assert(end > start);
// Python f-string braces become literal JS braces in the rendered dashboard.
const handler = source.slice(start, end).replaceAll('{{', '{').replaceAll('}}', '}');
const script = new vm.Script('(async()=>{\n' + handler + '\n})()');
const cases = [
  {name:'409 enrolled card',response:{ok:false,json:async()=>({ok:false,error:'registered'})},
    expected:'Роутер node-1: registered'},
  {name:'network error',networkError:true,expected:/ошибка соединения/},
  {name:'invalid JSON',response:{ok:true,json:async()=>{throw Error('invalid JSON')}},
    expected:/Не удалось подтвердить удаление/},
  {name:'null response',response:{ok:true,json:async()=>null},
    expected:/Не удалось подтвердить удаление/},
  {name:'HTTP failure with misleading body',response:{ok:false,json:async()=>({ok:true})},
    expected:/Не удалось подтвердить удаление/},
  {name:'cancel',cancel:true},
  {name:'successful deletion',response:{ok:true,json:async()=>({ok:true})},deleted:true},
];
(async()=>{
  for (const test of cases) {
    const alerts=[], messages=[];
    const state=new Map([['node-1',1],['node-2',2]]);
    let fetches=0, refreshes=0, clears=0;
    await script.runInNewContext({
      ev:{target:{dataset:{delete:'node-1'}}},
      confirm:()=>!test.cancel,
      fetch:async(url,options)=>{
        fetches++;
        assert.equal(url,'/api/router/node-1/delete');
        assert.equal(options.method,'POST');
        if(test.networkError) throw Error('offline');
        return test.response;
      },
      alert:message=>alerts.push(message),
      showRouterMsg:(message,bad)=>messages.push([message,bad]),
      wolStateByRouter:state,noteStateByRouter:state,vpsHostDrafts:state,
      diagnosticDrafts:state,expandedGroupPickers:state,expandedActionPanels:state,
      expandedCardDetails:state,actionPanelId:id=>id,
      saveWolPassword:(id,password)=>{assert.equal(id,'node-1');assert.equal(password,'');clears++},
      loadRouters:async()=>{refreshes++},
    });
    assert.equal(fetches,test.cancel?0:1,test.name);
    assert.equal(refreshes,test.deleted?1:0,test.name);
    assert.equal(clears,test.deleted?1:0,test.name);
    assert.equal(state.has('node-1'),!test.deleted,test.name);
    assert.equal(state.get('node-2'),2,test.name);
    assert.equal(alerts.length,test.expected?1:0,test.name);
    if(test.expected) {
      if(typeof test.expected==='string') assert.equal(alerts[0],test.expected);
      else assert.match(alerts[0],test.expected);
      assert.deepEqual(messages,[[alerts[0],true]]);
    }
    console.log('PASS',test.name);
  }
})().catch(error=>{console.error(error);process.exitCode=1});
