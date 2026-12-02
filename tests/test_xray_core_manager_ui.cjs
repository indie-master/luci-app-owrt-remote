const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('vps/static/xray-core-manager.html', 'utf8');
const script = html.match(/<script>([\s\S]+?)<\/script>/)[1];
const id = '12345678-1234-4234-8234-123456789abc';

function page(info, stored, { states = [], reject = false, failStorage = false, routerDraft = null, routerTasks = false } = {}) {
  const element = () => ({
    value: '', options: [], textContent: '', dataset: {},
    replaceChildren(...options) { this.options = options; this.value = options[0]?.value ?? ''; },
    append(option) { this.options.push(option); if (!this.value) this.value = option.value; },
  });
  const stop = Object.assign(element(), { dataset: { action: 'stop' } });
  const nodes = new Map();
  const calls = [];
  const storage = new Map(stored ? [['ro-core-pending-request', stored]] : []);
  if (routerDraft) storage.set('ro-router-core-request', JSON.stringify(routerDraft));
  const confirms = [];
  const timers = new Map();
  let timerId = 0;
  vm.runInNewContext(script, {
    document: {
      body: { dataset: { csrf: 'test-csrf', routerCoreCsrf: routerTasks ? 'router-csrf' : '' } },
      documentElement: { dataset: {} },
      getElementById(key) {
        if (!nodes.has(key)) nodes.set(key, element());
        return nodes.get(key);
      },
      createElement: element,
      querySelectorAll(selector) { return selector === '[data-action]' ? [stop] : []; },
    },
    Option: function Option(text, value) { Object.assign(this, { text, value }); },
    navigator: { language: 'en' },
    localStorage: {
      getItem: key => storage.get(key),
      setItem: (key, value) => {
        if (failStorage) throw Error('storage unavailable');
        storage.set(key, value);
      },
      removeItem: key => storage.delete(key),
    },
    crypto: require('node:crypto').webcrypto,
    performance, AbortController, URLSearchParams,
    setInterval() {},
    confirm: message => { confirms.push(message); return true; },
    async fetch(path, options) {
      calls.push({ path, options });
      if (options.method === 'POST') {
        if (reject) return { ok: false, json: async () => ({ ok: false, request_state: 'rejected', error: 'invalid CSRF' }) };
        throw Error('lost IPC response');
      }
      if (path.startsWith('/api/router-core/tasks')) {
        const payload = path.includes('?') ? { inventory: {}, tasks: [], blocker: '',
          request_time_ms: info.request_time_ms,
          watch: routerDraft ? { request_id: routerDraft.request_id, state: 'trial' } : null } :
          { routers: [{ id: 'router-one', name: 'Router' }] };
        return { ok: true, json: async () => ({ ok: true, ...payload }) };
      }
      const payload = path.endsWith('/info') ? info :
        states.shift() ?? { job: { id, status: 'running', action: 'stop' } };
      return { ok: true, json: async () => ({ ok: true, ...payload }) };
    },
    setTimeout(callback) { timers.set(++timerId, callback); return timerId; },
    clearTimeout(id) { timers.delete(id); },
  });
  return { stop, calls, confirms, storage, nodes, poll: async () => {
    assert.ok(timers.size);
    const [id, callback] = timers.entries().next().value;
    timers.delete(id);
    callback();
    await tick();
  } };
}

const tick = () => new Promise(resolve => setImmediate(resolve));

(async () => {
  const base = { maintenance_hold: false, releases: [], rollbacks: [], active: true, may_stop: true,
    request_time_ms: 1_795_824_000_000 };
  const submission = page(base, null, { states: [{ job: null }] });
  await tick();
  assert.equal(submission.stop.disabled, false);
  await submission.stop.onclick();
  await tick();
  assert.equal(submission.confirms.length, 2);
  const posts = submission.calls.filter(call => call.options.method === 'POST');
  assert.equal(posts.length, 1);
  assert.equal(posts[0].options.headers['X-Core-Action-CSRF'], 'test-csrf');
  const payload = JSON.parse(posts[0].options.body);
  assert.equal(payload.confirm_disconnect, true);
  assert.ok(submission.calls.some(call => call.path.endsWith('/job/' + payload.request_id)));
  assert.equal(submission.stop.disabled, true);

  assert.match(payload.request_id, /^[0-9a-f]{8}-[0-9a-f]{4}-7/);
  assert.equal(submission.storage.get('ro-core-pending-request'), payload.request_id);
  await submission.stop.onclick();
  assert.equal(submission.calls.filter(call => call.options.method === 'POST').length, 1);

  const late = page(base, payload.request_id, { states: [
    { job: null, request_state: 'unknown' },
    { job: { id: payload.request_id, status: 'running', action: 'stop' } },
    { job: { id: payload.request_id, status: 'success', action: 'stop' } },
  ] });
  await tick();
  assert.equal(late.stop.disabled, true);
  assert.equal(late.storage.get('ro-core-pending-request'), payload.request_id);
  await late.poll();
  assert.equal(late.stop.disabled, true);
  assert.match(late.nodes.get('job').textContent, /Running/);
  await late.poll();
  assert.equal(late.stop.disabled, false);
  assert.equal(late.storage.has('ro-core-pending-request'), false);
  assert.ok(late.calls.every(call => !call.options.method));

  const closed = page(base, payload.request_id, { states: [
    { job: null }, { job: null, request_state: 'closed' },
  ] });
  await tick();
  assert.equal(closed.stop.disabled, true);
  await closed.poll();
  assert.equal(closed.stop.disabled, false);
  assert.equal(closed.storage.has('ro-core-pending-request'), false);
  assert.match(closed.nodes.get('job').textContent, /request window has closed/);

  const rejected = page(base, null, { reject: true });
  await tick();
  await rejected.stop.onclick();
  assert.equal(rejected.stop.disabled, false);
  assert.equal(rejected.storage.has('ro-core-pending-request'), false);
  assert.match(rejected.nodes.get('job').textContent, /Request rejected/);
  assert.ok(rejected.calls.every(call => !call.path.includes('/job/')));

  const noStorage = page(base, null, { failStorage: true });
  await tick();
  await noStorage.stop.onclick();
  assert.ok(noStorage.calls.every(call => !call.options.method));

  for (const flags of [{ maintenance_hold: true }, { recovery_pending: true }]) {
    const held = page({ ...base, ...flags });
    await tick();
    assert.equal(held.stop.disabled, true);
  }

  const reloaded = page({ ...base, active_job: { id, action: 'stop', status: 'running' } });
  const afterLostResponse = page(base, id);
  await tick();
  for (const flow of [reloaded, afterLostResponse]) {
    assert.ok(flow.calls.some(call => call.path.endsWith('/job/' + id)));
    assert.ok(flow.calls.every(call => !call.options.method));
    assert.equal(flow.stop.disabled, true);
  }
  const router = page(base, null, { routerTasks: true });
  await tick();
  router.nodes.get('routerCoreAction').value = 'restart';
  await router.nodes.get('routerCoreForm').onsubmit({ preventDefault() {} });
  const storedRouter = JSON.parse(router.storage.get('ro-router-core-request'));
  const routerPost = router.calls.find(call => call.path === '/api/router-core/tasks' && call.options.method === 'POST');
  assert.equal(routerPost.options.headers['X-Unified-Xray-CSRF'], 'router-csrf');
  assert.equal(JSON.parse(routerPost.options.body).request_id, storedRouter.request_id);
  assert.match(storedRouter.request_id, /^[0-9a-f]{12}7[0-9a-f]{3}[89ab][0-9a-f]{15}$/);
  const routerReload = page(base, null, { routerTasks: true, routerDraft: storedRouter });
  await tick();
  assert.ok(routerReload.calls.some(call => call.path.includes('request_id=' + storedRouter.request_id)));
  assert.ok(routerReload.calls.every(call => call.options.method !== 'POST'));
  assert.equal(routerReload.nodes.get('routerCoreSubmit').disabled, true);
})().catch(error => { console.error(error); process.exitCode = 1; });
