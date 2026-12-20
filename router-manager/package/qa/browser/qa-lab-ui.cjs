// Use the disposable guest by default. Remote checks require an explicit target.
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const http = require('node:http'), readline = require('node:readline');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const home = process.argv.includes('--remote') || process.argv.includes('--home');
const editorTest = process.argv.includes('--editor-roundtrip');
const methodLifecycleTest = process.argv.includes('--method-lifecycle');
const powerClean = process.argv.includes('--power-clean');
const powerTest = powerClean || process.argv.includes('--power');
const powerRead = process.argv.includes('--power-read');
const cardsTest = process.argv.includes('--cards');
const zapretLogoTest = process.argv.includes('--zapret-logo');
const distinctRulesTest = process.argv.includes('--distinct-rules');
const proxyLatencyTest = process.argv.includes('--proxy-latency');
const distributionToolsTest = process.argv.includes('--distribution-tools');
const manualDistributionTest = process.argv.includes('--manual-distribution');
const stableDragTest = process.argv.includes('--stable-drag');
const draftRemovalTest = process.argv.includes('--draft-removal');
const headerRouteStatusTest = process.argv.includes('--header-route-status');
const journalActionsTest = process.argv.includes('--journal-actions');
const profileTest = process.argv.includes('--profile-editor');
const rustTransition = process.argv.includes('--rust-transition');
const rustFresh = process.argv.includes('--rust-fresh');
const modulesTest = process.argv.includes('--modules');
const modulesLayoutTest = process.argv.includes('--modules-layout');
const coreLimitTest = process.argv.includes('--core-limit');
const proxyStopTest = process.argv.includes('--proxy-stop');
const ruleProxySwitchTest = process.argv.includes('--rule-proxy-switch');
const uxResponseTest = process.argv.includes('--ux-response');
const routeRedrawTest = process.argv.includes('--route-redraw');
const ruleToolsTest = process.argv.includes('--rule-tools');
const labContainer = process.env.KEDRTM_LAB_CONTAINER || 'kedrtm-arm64-qa';
if (!/^kedrtm-arm64-qa(?:-[a-z0-9-]+)?$/.test(labContainer)) throw Error('Invalid disposable guest');
if ((rustTransition || rustFresh || modulesTest || uxResponseTest || routeRedrawTest || ruleToolsTest || (coreLimitTest || proxyStopTest || ruleProxySwitchTest) && !home) && (home || execFileSync('docker', ['inspect', '-f',
  '{{.State.Status}} {{.HostConfig.NetworkMode}} {{len .HostConfig.PortBindings}}', labContainer],
  { encoding: 'utf8', timeout: 5000 }).trim() !== 'running none 0')) throw Error('Rust package QA requires an isolated guest');
const reportSuffix = process.env.KEDRTM_LAB_REPORT_SUFFIX || '';
if (reportSuffix && !/^[a-z0-9-]{1,40}$/.test(reportSuffix)) throw Error('Invalid lab report suffix');
const reportDirectory = path.resolve(__dirname, '../../../build/qa');
const reportFile = name => path.join(reportDirectory, name);
const labReport = name => reportFile(name + (reportSuffix ? '-' + reportSuffix : '') + '.json');
if (home && (powerTest || methodLifecycleTest)) throw Error('Mutating UI checks require the disposable OpenWrt guest');
if(home&&!cardsTest&&!stableDragTest&&!journalActionsTest&&!profileTest&&!editorTest&&!powerRead&&!modulesLayoutTest&&!coreLimitTest&&!proxyStopTest&&!ruleProxySwitchTest&&!process.argv.includes('--theme')&&!process.argv.includes('--order'))throw Error('Select a supported remote acceptance test');
const qaUrl = process.env.KEDRTM_QA_URL;
const qaSsh = process.env.KEDRTM_QA_SSH;
if (home && (!qaUrl || !qaSsh)) throw Error('Set KEDRTM_QA_URL and KEDRTM_QA_SSH for the test router');
const sshArgs = ['-o', 'BatchMode=yes'];
if (process.env.KEDRTM_QA_SSH_KEY) sshArgs.push('-i', process.env.KEDRTM_QA_SSH_KEY);
const routerAgent = process.env.KEDRTM_ROUTER_SSH_AUTH_SOCK;
const fixture = name => fs.readFileSync(path.join(__dirname, 'fixtures', name + '.sh'), 'utf8');
const remote = input => {
  const router = [...sshArgs,'--',qaSsh,"tr -d '\\r' | sh"];
  const [command, args] = !home
    ? ['docker', ['exec','-i',labContainer,'sh','/recipe/lab/lab-ssh.sh']]
    : routerAgent
      ? ['wsl', ['--','env','SSH_AUTH_SOCK='+routerAgent,'ssh',...router]]
      : ['ssh', router];
  return execFileSync(command, args, { input, encoding: 'utf8', timeout: 60000, maxBuffer: 1024 * 1024 });
};
let base, bridge, bridgeReplies, proxy, catalogProbe, pingFixture, methodFixture;
fs.mkdirSync(reportDirectory, { recursive: true });
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kedrtm-package-lab-'));
const browser = spawn('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  ['--headless=new', '--disable-gpu', '--disable-background-networking', '--disable-extensions',
    '--disable-default-apps', '--disable-sync', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'],
  { windowsHide: true, stdio: 'ignore' });
let ws, session;
(async () => {
  // Carry guest HTTP over stdio so the test needs no published Docker port.
  if(home)base=new URL(qaUrl).origin;
  else {
  bridge = spawn('docker', ['exec', '-i', labContainer, 'kedrtm-build', 'lab-http-bridge'],
    { windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
  const exchanges = new Map(); let requestId = 0;
  bridgeReplies = readline.createInterface({ input: bridge.stdout });
  bridgeReplies.on('line', line => {
    const response = JSON.parse(line), pending = exchanges.get(response.id);
    if (!pending) return;
    exchanges.delete(response.id);
    const body = Buffer.from(response.body, 'base64');
    const headers = response.headers.filter(([name]) => !['connection', 'transfer-encoding', 'content-length'].includes(name.toLowerCase()));
    headers.push(['Content-Length', String(body.length)]);
    const deliver = () => {
      pending.response.writeHead(response.status, headers.flat());
      pending.response.end(body);
    };
    if (pending.gate) pending.gate.release = deliver;
    else deliver();
  });
  proxy = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks);
      if (methodFixture && body.length) {
        let rpc;
        try { rpc = JSON.parse(body); } catch { }
        const batch = Array.isArray(rpc) && rpc.length === 1;
        if (batch) rpc = rpc[0];
        if (rpc?.params?.[1] === 'luci.kedrtm') {
          const value = methodFixture(rpc.params[2], rpc.params[3]);
          if (value !== undefined) {
            Promise.resolve(value).then(value => {
              response.writeHead(200, {'Content-Type': 'application/json'});
              const reply = {jsonrpc:'2.0', id:rpc.id, result:[0, value]};
              response.end(JSON.stringify(batch ? [reply] : reply));
            }, () => {
              response.writeHead(500);
              response.end();
            });
            return;
          }
        }
      }
      if (pingFixture && body.length) {
        let rpc;
        try { rpc = JSON.parse(body); } catch { }
        if (rpc?.params?.[1] === 'luci.kedrtm' && rpc.params[2] === 'proxy_ping') {
          const ids = JSON.parse(rpc.params[3].ids);
          if (ids.length && ids.every(id => id.startsWith('qa_batch_'))) {
            pingFixture(ids, proxies => {
              response.writeHead(200, {'Content-Type': 'application/json'});
              response.end(JSON.stringify({jsonrpc:'2.0', id:rpc.id, result:[0, {proxies}]}));
            });
            return;
          }
        }
      }
      let gate;
      if (catalogProbe && body.length) {
        try {
          const call = JSON.parse(body.toString('utf8'));
          if (call.params?.[1] === 'luci.kedrtm') gate = catalogProbe(call.params[2], call.params[3]?.id);
        } catch { /* Other requests do not carry a LuCI RPC call. */ }
      }
      const id = ++requestId; exchanges.set(id, {response, gate});
      bridge.stdin.write(JSON.stringify({ id, method: request.method, path: request.url,
        headers: { ...request.headers, connection: 'close' }, body: body.toString('base64') }) + '\n');
    });
  });
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
  base = 'http://127.0.0.1:' + proxy.address().port;
  }
  let port;
  for (let attempt = 0; attempt < 60; attempt++) {
    try { port = +fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0]; break; } catch {}
    await wait(250);
  }
  if (!port) throw Error('Private browser did not start');
  const target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(item => item.type === 'page');
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  const pending = new Map(), errors = [];
  let seq = 0;
  ws.onmessage = event => {
    const message = JSON.parse(event.data);
    if (message.id && pending.has(message.id)) {
      const task = pending.get(message.id); pending.delete(message.id);
      clearTimeout(task.timer);
      message.error ? task.reject(Error(message.error.message)) : task.resolve(message.result);
    } else if (message.method === 'Runtime.exceptionThrown') {
      errors.push(message.params.exceptionDetails.exception?.description || message.params.exceptionDetails.text);
    }
  };
  const call = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++seq;
    const timer = setTimeout(() => { pending.delete(id); reject(Error('CDP timed out: ' + method)); }, 45000);
    pending.set(id, { resolve, reject, timer }); ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
  const evaluate = async (expression, tab) => {
    const result = await call('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, tab);
    if (result.exceptionDetails) throw Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
    return result.result.value;
  };
  const until = async (expression, label, timeout = 90000, tab) => {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) { if (await evaluate(expression, tab)) return; await wait(500); }
    throw Error(label + ': timed out');
  };
  console.log('Lab UI: creating disposable guest session');
  session = JSON.parse(remote(`ubus call session create '{"timeout":${modulesLayoutTest ? 150 : 900}}'\n`)).ubus_rpc_session;
  const requests = modulesLayoutTest || (coreLimitTest || proxyStopTest || ruleProxySwitchTest) && home ? [
    ['set', { ubus_rpc_session: session, values: { username: 'root', token: session } }],
    ['grant', { ubus_rpc_session: session, scope: 'ubus', objects: [
      ['session','access'], ['luci','getFeatures'], ['luci','getBoard'], ['uci','get'], ['uci','changes'],
      ...['read','power_status','activation_current','activation_preview','modules_read','module_features','route_probe_status',
        'routing_read','dns_read','core_limits_read','job_lookup','job_status']
        .map(method => ['luci.kedrtm', method])
    ] }],
    ['grant', { ubus_rpc_session: session, scope: 'uci', objects: [['luci','read'], ['system','read']] }],
    ['grant', { ubus_rpc_session: session, scope: 'access-group', objects:
      ['luci-base','luci-app-kedrtm','luci-app-router-panel','luci-app-kedrtm-journal'].map(group => [group,'read']) }]
  ] : [
    ['set', { ubus_rpc_session: session, values: { username: 'root', token: session } }],
    ['grant', { ubus_rpc_session: session, scope: 'ubus', objects: [['*', '*']] }],
    ['grant', { ubus_rpc_session: session, scope: 'uci', objects: [['*', 'read'], ['*', 'write']] }],
    ['grant', { ubus_rpc_session: session, scope: 'access-group', objects:
      ['luci-base', 'luci-app-kedrtm', 'luci-app-router-panel', 'luci-app-kedrtm-journal', 'luci-app-router-manager',
        'luci-app-router-manager-control', 'luci-app-router-manager-catalog',
        'luci-app-router-manager-catalog-write', 'luci-app-router-manager-distribution']
        .flatMap(name => [[name, 'read'], [name, 'write']]) }]
  ];
  remote(requests.map(([method, request]) => `ubus call session ${method} '${JSON.stringify(request)}' >/dev/null`).join('\n') + '\n');
  await call('Runtime.enable'); await call('Network.enable'); await call('Page.enable');
  await call('Network.setCookie', { name: 'sysauth_http', value: session, url: base + '/', httpOnly: true, sameSite: 'Lax' });
  await call('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  const point = element => evaluate(`(() => {
    const rect=(${element}).getBoundingClientRect();
    return {x:Math.round((rect.left+rect.right)/2),y:Math.round((rect.top+rect.bottom)/2)};
  })()`);
  const mouse = (type, position, held=false) => call('Input.dispatchMouseEvent', {type,...position,
    button:type==='mouseMoved'&&!held?'none':'left',buttons:held?1:0,clickCount:type==='mouseMoved'?0:1});
  const begin = async (from,to) => {
    await mouse('mouseMoved',from);
    await mouse('mousePressed',from,true);
    await mouse('mouseMoved',{x:from.x+12,y:from.y+2},true);
    await mouse('mouseMoved',to,true);
    await mouse('mouseMoved',{x:to.x+3,y:to.y},true);
  };
  console.log('Lab UI: opening installed LuCI');
  await call('Page.navigate', { url: base + '/cgi-bin/luci/admin/services/KedrTM' });
  const checkRouteRedraw = require('./qa-route-redraw.cjs');
  if (ruleToolsTest) {
    await until("!!document.querySelector('.kedrtm-add-method')", 'Proxies tab');
    const tools = {evaluate, until, wait, setFixture(value) { methodFixture = value; },
      viewport: (width,height) => call('Emulation.setDeviceMetricsOverride',
        {width,height,deviceScaleFactor:1,mobile:width<600})};
    const icons = await require('./qa-icon-feedback.cjs')(tools);
    const rules = await require('./qa-rule-tools.cjs')(tools);
    const details = await require('./qa-rule-details.cjs')(tools);
    if (errors.length) throw Error(JSON.stringify(errors));
    console.log(JSON.stringify({icons, rules, details, errors}));
    return;
  }
  if (routeRedrawTest || uxResponseTest) {
    await until("!!document.querySelector('.kedrtm-add-method')", 'Proxies tab');
    const routeRedraw = await checkRouteRedraw({evaluate, setFixture(value) { pingFixture = value; },
      setJobFixture(value) { methodFixture = value; }});
    if (!checkRouteRedraw.passed(routeRedraw) || errors.length)
      throw Error('Route redraw: ' + JSON.stringify({routeRedraw, errors}));
    if (routeRedrawTest) {
      console.log(JSON.stringify({routeRedraw, errors}));
      return;
    }
    const rulePicker = await require('./qa-rule-picker.cjs')(evaluate);
    const iconFeedback = await require('./qa-icon-feedback.cjs')({evaluate, until, wait,
      setFixture(value) { methodFixture = value; }});
    const vpnFeedback = await require('./qa-vpn-feedback.cjs')({evaluate, until,
      setFixture(value) { methodFixture = value; }});
    await call('Performance.enable');
    const pings = await require('./qa-proxy-pings.cjs')({evaluate, until, wait,
      metrics: () => call('Performance.getMetrics'), setFixture(value) { pingFixture = value; }});
    const subscription = await evaluate(`(async () => {
      const modules = performance.getEntriesByType('resource')
        .map(e => e.name.match(/\\/routermanager\\/([^/]+)\\.js(?:\\?|$)/)?.[1]);
      const requireInstalled = prefix => L.require('routermanager.' + modules.find(name => name?.startsWith(prefix)));
      const [card, editor] = await Promise.all([requireInstalled('proxy_card_v'), requireInstalled('method_editor_v')]);
      const servers = Array.from({length:256}, (_, i) => ({
        id:'s'+i, label:'Server '+i, enabled:true, server:'127.0.0.1', port:4400+i, transport:'tcp'
      }));
      const method = {id:'qa_subscription', label:'QA subscription', kind:'vless_subscription', subscription:{servers}};
      let rendered;
      const completeRender = new Promise(resolve => rendered = resolve);
      const list = card.subscription(method, () => ({dot:E('span')}), rendered);
      const closed = !list.querySelector('li');
      const expand = details => new Promise(resolve => {
        details.addEventListener('toggle', resolve, {once:true});
        details.open = true;
      });
      document.body.append(list);
      try {
        let started;
        list.addEventListener('toggle', () => started = performance.now(), {capture:true, once:true});
        await expand(list);
        const firstTaskMs = Math.round((performance.now() - started) * 10) / 10;
        const firstRows = list.querySelectorAll('li').length;
        const firstRow = list.querySelector('li');
        const loading = () => !!list.querySelector('progress:indeterminate:not([hidden])')?.getClientRects().length;
        const immediate = !!firstRow && firstRows <= 24 && loading();
        list.open = false;
        const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
        await frame();
        await frame();
        const paused = list.querySelectorAll('li').length === firstRows;
        await expand(list);
        await completeRender;
        const complete = list.querySelectorAll('li').length === servers.length && !loading();
        const retained = list.querySelector('li') === firstRow;
        const editorStarted = performance.now();
        editor.open({method, revision:'0'.repeat(64), modules:{'xray-rust':true}, coreProxyKinds:['vless_subscription']});
        const editorTaskMs = Math.round((performance.now() - editorStarted) * 10) / 10;
        const form = document.querySelector('.kedrtm-method-editor');
        const editorInitialRows = form.querySelectorAll('details[data-subscription-server]').length;
        const editorLoading = () => !!form.querySelector('progress[data-subscription-editor-loading]:indeterminate')?.getClientRects().length;
        const editorImmediate = editorInitialRows === 0 && editorLoading();
        const unopened = !form.querySelector('[data-field=server-label]');
        const waitForServer = async id => {
          for (let i = 0; i < 90; i++) {
            const row = form.querySelector('[data-subscription-server=' + id + ']');
            if (row) return row;
            await frame();
          }
          throw Error('Missing editor row ' + id);
        };
        const firstEditor = await waitForServer('s0');
        await expand(firstEditor);
        const edited = firstEditor.querySelector('[data-field=server-label]');
        edited.value = 'Changed while loading';
        edited.dispatchEvent(new Event('input',{bubbles:true}));
        const lastEditor = await waitForServer('s255');
        await expand(lastEditor);
        const editorComplete = !editorLoading() &&
          form.querySelectorAll('details[data-subscription-server]').length === servers.length &&
          form.querySelectorAll('[data-field=server-label]').length === 2;
        const editorRetained = firstEditor.querySelector('[data-field=server-label]') === edited &&
          edited.value === 'Changed while loading';
        return {closed, complete, immediate, paused, retained, unopened,
          editorImmediate, editorComplete, editorRetained,
          measurements:{firstRows, firstTaskMs, editorInitialRows, editorTaskMs}};
      } finally {
        list.remove();
        document.querySelector('.kedrtm-method-editor [data-kedrtm-dismiss]')?.click();
      }
    })()`);
    const feedback = await evaluate(`(async () => {
      const {begin} = await L.require('routermanager.operation_v4');
      let handle, activated = false;
      const button = E('button', {type:'button', style:'position:fixed;top:8px;left:8px;z-index:1001', click:() => {
        if (handle) activated = true;
        else handle = begin('Проверка', 'Выполняется…');
      }}, 'Проверка');
      document.body.append(button);
      try {
        button.focus();
        button.click();
        const dialog = () => document.querySelector('dialog.kedrtm-operation:modal');
        const immediate = !!dialog()?.querySelector('progress:indeterminate');
        handle.finish('Готово');
        const bounds = button.getBoundingClientRect();
        const finished = !dialog() && !!document.querySelector('.kedrtm-operation-finished:not([hidden])') &&
          document.activeElement === button && document.elementFromPoint(bounds.x + 1, bounds.y + 1) === button;
        button.click();
        handle.end();
        const status = E('span', {role:'status'});
        const node = E('div', {hidden:true}, status);
        document.body.appendChild(node);
        const inline = begin('Проверка', 'Выполняется…', {node, status});
        try {
          const inlineStarted = !node.hidden && status.textContent === 'Выполняется…' && !dialog();
          inline.finish('Настройки сохранены.');
          const inlineFinished = node.hidden && !dialog() &&
            document.querySelector('.kedrtm-operation-finished:not([hidden])')?.textContent === 'Настройки сохранены.';
          return {immediate, finished, activated, inlineStarted, inlineFinished};
        } finally { inline.end(); node.remove(); }
      } finally { button.remove(); handle?.end(); }
    })()`);
    const tab = await evaluate(`(() => {
      const button = [...document.querySelectorAll('.kedrtm-tab')].find(item => item.textContent === 'Настройки');
      button.click();
      const panel = [...document.querySelectorAll('.kedrtm-pane')].find(item => item.style.display !== 'none');
      const loader = panel.querySelector('progress:indeterminate');
      button.click();
      return {immediate: !!loader && button.getAttribute('aria-selected') === 'true', reused: loader === panel.querySelector('progress')};
    })()`);
    await until("!!document.querySelector('.kedrtm-pane:not([style*=none]) .kedrtm-dns-settings')", 'Settings loaded');
    await evaluate("[...document.querySelectorAll('.kedrtm-tab')].find(item => item.textContent === 'Правила').click()");
    const editor = "document.querySelector('.kedrtm-catalog-own')";
    const readyRule = `${editor} && !${editor}.querySelector('.kedrtm-rule-placeholder[role=status]')`;
    await until(`${readyRule} && !!${editor}.querySelector('textarea[placeholder]')`, 'Catalog editor');
    const initial = await evaluate(`${editor}.selectedRule()`);
    const availableRules = JSON.parse(remote("ubus call luci.kedrtm routing_read '{}'\n")).categories;
    const other = availableRules.find(rule => rule.id !== initial)?.id;
    if (!other) throw Error('The editor response test needs two rules');
    const gates = new Map([[other, {}], [initial, {}], ['preview', {}]]), reads = [];
    catalogProbe = (method, id) => {
      if (method === 'rule_read') { reads.push(id); return gates.get(id); }
      if (method === 'rule_preview') return gates.get('preview');
    };
    const waitForReply = async key => {
      for (let attempt = 0; attempt < 100; attempt++) {
        if (gates.get(key)?.release) return;
        await wait(100);
      }
      throw Error('Catalog response did not arrive: ' + key + ' reads=' + JSON.stringify(reads));
    };
    const selectRule = id => evaluate(`${editor}.selectRule(${JSON.stringify(id)})`);
    let catalog;
    try {
      await selectRule(other);
      await waitForReply(other);
      await selectRule(initial);
      await waitForReply(initial);
      await selectRule(other);
      const immediate = await evaluate(`!!${editor}.querySelector('.kedrtm-rule-placeholder[role=status]')`);
      gates.get(other).release(); gates.delete(other);
      await until(`${readyRule} && ${editor}.selectedRule() === ${JSON.stringify(other)}`, 'Latest rule opened');
      await evaluate(`window.kedrtmEditorResult = ${editor}.querySelector('.kedrtm-rule-editor-content').firstElementChild; true`);
      gates.get(initial).release(); gates.delete(initial);
      await wait(250);
      const reused = reads.filter(id => id === other).length === 1;
      const newerRuleKept = await evaluate(`window.kedrtmEditorResult === ${editor}.querySelector('.kedrtm-rule-editor-content').firstElementChild`);
      await selectRule(initial);
      await until(`${readyRule} && !!${editor}.querySelector('textarea[placeholder]')`, 'Original rule opened');
      const previewImmediate = await evaluate(`(() => {
        const root = ${editor};
        const address = root.querySelector('textarea[placeholder]');
        address.value = 'kedrtm-ux-preview.invalid';
        [...root.querySelectorAll('button')].find(button => button.textContent === 'Проверить новые адреса').click();
        return !!root.querySelector('[data-catalog-preview-progress] progress:indeterminate');
      })()`);
      await waitForReply('preview');
      gates.get('preview').release(); gates.delete('preview');
      await until("!!document.querySelector('.modal')?.innerText.includes('Изменения проверены')", 'Catalog preview completed');
      const previewCleared = await evaluate(`!${editor}.querySelector('[data-catalog-preview-progress]')`);
      catalog = {immediate, reused, newerRuleKept, previewImmediate, previewCleared};
    } finally {
      catalogProbe = null;
      for (const gate of gates.values()) gate.release?.();
    }
    const syncRequests = [];
    const syncButton = `${editor}.querySelector('[data-sync-refresh]')`;
    const syncProgress = `${editor}.querySelector('.kedrtm-rules-toolbar progress')`;
    const syncStatus = `${editor}.querySelector('[data-sync-status]')`;
    const waitingForSync = `${syncButton}.disabled && !${syncProgress}.hidden`;
    const waitForSyncRequest = async count => {
      for (let attempt = 0; attempt < 100 && syncRequests.length < count; attempt++) await wait(50);
      if (syncRequests.length !== count) throw Error('Unexpected catalog sync request count ' + syncRequests.length);
    };
    let syncFeedback;
    await until(`${syncButton} && !${syncButton}.disabled`, 'Catalog sync button ready');
    methodFixture = method => {
      if (method === 'rule_sync_status') return new Promise(resolve => syncRequests.push(resolve));
    };
    try {
      const immediate = await evaluate(`(() => {
        const button = ${syncButton};
        button.click();
        button.click();
        return button.disabled && ${syncProgress}.matches(':indeterminate') &&
          ${syncProgress}.getBoundingClientRect().width > 0;
      })()`);
      await waitForSyncRequest(1);
      syncRequests[0]({error:'qa_sync_failed'});
      await until(`!${syncButton}.disabled && ${syncProgress}.hidden &&
        ${syncStatus}.textContent === _('Не удалось прочитать расписание обновлений.')`, 'Catalog sync failure cleared');
      await evaluate(`${syncButton}.click(); true`);
      await waitForSyncRequest(2);
      await evaluate(`${editor}.refresh(); true`);
      await waitForSyncRequest(3);
      syncRequests[1]({error:'qa_stale_sync'});
      await wait(200);
      const latestPending = await evaluate(waitingForSync);
      syncRequests[2]({worker_phase:'updated', catalogs:[]});
      await until(`!${syncButton}.disabled && ${syncProgress}.hidden &&
        ${syncStatus}.textContent === _('Последнее автообновление применено.')`, 'Latest catalog sync completed');
      syncFeedback = {immediate, latestPending};
    } finally {
      methodFixture = null;
      for (const resolve of syncRequests) resolve({worker_phase:'idle', catalogs:[]});
    }
    if (![...Object.values(subscription), ...Object.values(feedback), ...Object.values(tab), ...Object.values(catalog),
      ...Object.values(syncFeedback), ...Object.values(vpnFeedback)].every(Boolean) || errors.length)
      throw Error('Immediate feedback failed: ' + JSON.stringify({subscription, feedback, tab, catalog, syncFeedback, vpnFeedback, errors}));
    const methodRedraw = await require('./qa-method-redraw.cjs')({evaluate, until,
      setFixture(value) { methodFixture = value; }});
    if (!methodRedraw.updated || methodRedraw.retained !== methodRedraw.total ||
        methodRedraw.subscriptions !== 2 || methodRedraw.actions !== 1 || methodRedraw.reads !== 1 ||
        !methodRedraw.drag.visible || !methodRedraw.drag.title || methodRedraw.drag.previewRows !== 0 ||
        !methodRedraw.drag.cancelled || !methodRedraw.drag.retained || !methodRedraw.drag.opened || errors.length)
      throw Error('Proxy state redraw: ' + JSON.stringify({methodRedraw, errors}));
    const ruleInitialization = await require('./qa-rule-initialize.cjs')({evaluate, until, wait,
      setFixture(value) { methodFixture = value; }});
    if (errors.length) throw Error('Rule initialization: ' + JSON.stringify(errors));
    const routeNavigation = await checkRouteRedraw.navigation({evaluate, until,
      open: () => call('Page.navigate', {url: base + '/cgi-bin/luci/admin/services/KedrTM?tab=proxies'}),
      setJobFixture(value) { methodFixture = value; }});
    console.log(JSON.stringify({pings, subscription, feedback, tab, catalog, routeRedraw, rulePicker,
      iconFeedback, methodRedraw, ruleInitialization, routeNavigation, syncFeedback, vpnFeedback, errors}));
    return;
  }
  if (ruleProxySwitchTest) {
    await until("!!document.querySelector('[data-catalog-chain] [data-rule-proxy-enabled]')", 'Rule proxy switches');
    const routing = () => JSON.parse(remote("ubus call luci.kedrtm routing_read '{}'\n"));
    const checked = await evaluate(`(() => {
      const cards = () => [...document.querySelectorAll('[data-catalog-chain]')];
      const toggles = card => [...card.querySelectorAll('[data-rule-proxy-enabled]')];
      const initial = cards().find(card => toggles(card).length && toggles(card).every(input => input.checked));
      if (!initial) throw Error('No rule with enabled proxies');
      const id = initial.dataset.catalogChain;
      const card = () => cards().find(row => row.dataset.catalogChain === id);
      const snapshot = () => cards().filter(row => row !== card()).map(row =>
          toggles(row).map(input => [input.dataset.ruleProxyEnabled, input.checked, input.indeterminate]));
      const before = JSON.stringify(snapshot());
      const original = toggles(initial).map(input => input.dataset.ruleProxyEnabled);
      const click = proxy => toggles(card()).find(input => input.dataset.ruleProxyEnabled === proxy).click();
      for (const proxy of original) click(proxy);
      const off = toggles(card()).length === original.length && toggles(card()).every(input => !input.checked);
      const direct = !!card().querySelector('[data-rule-direct]');
      const independent = before === JSON.stringify(snapshot());
      click(original[0]);
      const enabled = toggles(card()).find(input => input.dataset.ruleProxyEnabled === original[0]).checked;
      document.querySelector('[data-reset-routes]').click();
      const reset = toggles(card()).length === original.length && toggles(card()).every(input => input.checked);
      return {id, original, off, direct, independent, enabled, reset};
    })()`);
    const {id, original, ...draft} = checked;
    await call('Emulation.setDeviceMetricsOverride', {width:390,height:844,deviceScaleFactor:1,mobile:false});
    const narrow = await evaluate('document.documentElement.scrollWidth <= innerWidth + 1');
    if (!Object.values(draft).every(Boolean) || !narrow || errors.length)
      throw Error('Rule switch browser check failed: ' + JSON.stringify({draft,narrow,errors}));
    let persisted = false;
    if (!home) {
      remote('test "$(cat /root/kedrtm-module-fixture/isolated-openwrt)" = "Isolated KedrTM module test guest"\n');
      const before = routing();
      const change = async () => {
        await evaluate(`(() => {
          for (const id of ${JSON.stringify(original)}) {
            const card = [...document.querySelectorAll('[data-catalog-chain]')].find(row => row.dataset.catalogChain === ${JSON.stringify(id)});
            [...card.querySelectorAll('[data-rule-proxy-enabled]')].find(input => input.dataset.ruleProxyEnabled === id).click();
          }
          document.querySelector('[data-save-routes]').click();
        })()`);
        await until("!!document.querySelector('[data-save-routes]')?.disabled && !document.querySelector('[data-reset-routes]:not([hidden])')", 'Saved proxy switches');
      };
      await change();
      const after = routing();
      const old = before.categories.find(row => row.id === id);
      const updated = after.categories.find(row => row.id === id);
      persisted = ['tcp', 'udp'].filter(protocol => old[protocol].failover?.length).every(protocol =>
        JSON.stringify(updated[protocol].disabled_methods) === JSON.stringify(old[protocol].failover)) &&
        JSON.stringify(after.categories.filter(row => row.id !== id)) === JSON.stringify(before.categories.filter(row => row.id !== id));
      await change();
      persisted = persisted && JSON.stringify(routing().categories) === JSON.stringify(before.categories);
      if (!persisted || errors.length) throw Error(JSON.stringify({persisted,errors}));
    }
    console.log(JSON.stringify({...draft,narrow,...(home ? {} : {persisted})}));
    return;
  }
  if (proxyStopTest) {
    const grid = 'document.querySelector(".kedrtm-proxy-grid")';
    const stop = '[data-method-action=stop-method]';
    await until(`!!${grid}?.querySelector('${stop}:enabled')`, 'Enabled proxy stop control');
    const cards = await evaluate(`[...${grid}.querySelectorAll('[data-method-id]')].map(card => ({
      label: card.querySelector('h4').textContent.trim(), count: card.querySelectorAll('${stop}').length,
      global: !!card.querySelector('[data-method-action=stop]')
    }))`);
    if (cards.some(card => card.count > 1 || card.global) ||
        !await evaluate('!!document.querySelector(".kedrtm-header [role=switch]")'))
      throw Error('Expected only a scoped stop on each proxy and a separate header switch');
    if (!home) {
      remote('test "$(cat /root/kedrtm-module-fixture/isolated-openwrt)" = "Isolated KedrTM module test guest"\n');
      const target = `[...${grid}.querySelectorAll('[data-method-id]')]
        .find(card => card.querySelector('h4').textContent.trim() === 'QA Stop Zapret')`;
      await evaluate(`(${target}).querySelector('${stop}:enabled').click()`);
      const confirm = `[...document.querySelectorAll('#modal_overlay button')]
        .find(button => button.textContent.trim() === 'Остановить')`;
      await until(`!!(${confirm})`, 'Confirm proxy stop');
      await evaluate(`(${confirm}).click()`);
      await until(`!!(${target})?.querySelector('[data-method-action=start]:enabled') &&
        !(${target}).querySelector('${stop}') &&
        document.querySelector('.kedrtm-routing-status')?.textContent.includes('Прокси остановлен.')`,
      'Proxy stopped and routing refreshed');
    }
    console.log(JSON.stringify({ cards, confirmedStop: !home }));
    return;
  }
  if (coreLimitTest) {
    const tab = `[...document.querySelectorAll('.kedrtm-tab-list [role=tab]')].find(b => b.textContent.trim() === 'Настройки')`;
    const field = `document.querySelector('[data-core-nofile=value]')`;
    const save = `document.querySelector('.kedrtm-tabs > .kedrtm-settings-actions [data-edit=dns]')`;
    const current = `document.querySelector('[data-core-nofile=active]')`;
    const overlay = 'document.querySelector("#modal_overlay .modal")';
    const form = 'document.querySelector(".kedrtm-dns-settings")';
    const read = method => JSON.parse(remote(`ubus call luci.kedrtm ${method} '{}'\n`));
    const initial = read('core_limits_read').nofile;
    await until(`!!(${tab})`, 'Settings tab', 20000);
    await evaluate(`(${tab}).click()`);
    await until(`(${field})?.valueAsNumber === ${initial} && !!(${save})`, 'Settings controls', 20000);
    const layout = await evaluate(`(() => {
      const form = ${form};
      const button = (${save}).getBoundingClientRect();
      const tabs = document.querySelector('.kedrtm-tab-list').getBoundingClientRect();
      return {height:form.getBoundingClientRect().height, right:button.left>=tabs.right && button.top<tabs.bottom,
        boxes:form.querySelectorAll('.cbi-section').length, nullText:form.innerText.split(/\\n/).some(line=>line.trim()==='null'),
        warning:form.innerText.includes('перезапустится'),
        refresh:[...form.querySelectorAll('button')].some(b=>b.textContent.trim()==='Обновить')};
    })()`);
    if (!layout.right || layout.height > 460 || layout.boxes || layout.nullText || layout.warning || layout.refresh)
      throw Error(JSON.stringify(layout));
    await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
    const mobile = await evaluate(`(${form}).scrollWidth <= (${form}).clientWidth + 1 && !!(${save})`);
    if (!mobile) throw Error('Settings overflow on a narrow screen');
    await call('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
    if (!home) {
      const set = value => remote(`ubus call luci.kedrtm core_limits_set '{"nofile":${value}}'\n`);
      const enter = value => evaluate(`(${field}).value = '${value}'; (${field}).dispatchEvent(new Event('input',{bubbles:true}))`);
      set(16384);
      await until(`(${field}).value === '16384'`, 'Clean field updates automatically', 12000);
      await enter(20480);
      set(12288);
      await until(`(${current}).textContent.includes('12288')`, 'Active limit updates automatically', 12000);
      if (await evaluate(`(${field}).value`) !== '20480') throw Error('Auto refresh replaced the draft');
      await enter(8191);
      await evaluate(`(${save}).click()`);
      await until(`document.querySelector('.kedrtm-settings-status').textContent.includes('8192')`, 'Range validation');
      await enter(20480);
      const generation = read('dns_read').core.generation;
      await evaluate(`(${save}).click()`);
      await until(`(${current}).textContent.includes('20480')`, 'Apply changes the limit', 12000);
      if (read('dns_read').core.generation !== generation) throw Error('Limit change restarted the core');
      const quic = "document.querySelector('[name=block_quic]')";
      const beforeQuic = read('dns_read').block_quic;
      await enter(24576);
      await evaluate(`(${quic}).click(); (${save}).click()`);
      await until(`(${overlay})?.textContent.includes('перезапустится')`, 'Restart confirmation shows after Apply');
      await evaluate(`[...(${overlay}).querySelectorAll('button')].find(b=>b.textContent==='Отмена').click()`);
      if (read('dns_read').block_quic !== beforeQuic || read('core_limits_read').active_nofile !== 20480)
        throw Error('Cancel applied changes');
      await evaluate(`(${save}).click(); [...(${overlay}).querySelectorAll('button')].find(b=>b.textContent==='Применить').click()`);
      await until(`document.querySelector('.kedrtm-settings-status').textContent.includes('Настройки применены')`, 'DNS settings applied', 70000);
      await until(`(${current}).textContent.includes('24576')`, 'The same Apply saves the new core limit', 15000);
      if (read('dns_read').block_quic === beforeQuic || read('core_limits_read').active_nofile !== 24576)
        throw Error('Apply did not update QUIC and the core limit');
    } else {
      await until(`(${current})?.textContent.includes('8192')`, 'Home live limit is 8192', 10000);
    }
    const result = await evaluate(`({value:(${field}).valueAsNumber,active:(${current}).textContent,
      min:Number((${field}).min),max:Number((${field}).max)})`);
    if (errors.length) throw Error(JSON.stringify(errors));
    const report = {...result,layout,mobile,autoRefreshTested:!home,draftPreserved:!home,applyWarningTested:!home};
    fs.writeFileSync(labReport((home ? 'home' : 'lab') + '-settings-browser'), JSON.stringify(report,null,2) + '\n');
    console.log(JSON.stringify(report));
    return;
  }
  if (modulesLayoutTest) {
    const layout = `[...document.querySelectorAll('.kedrtm-tab-list [role=tab]')].map(b => b.textContent.trim())`;
    const expected = ['Прокси', 'Правила', 'Модули', 'Настройки', 'Журнал'];
    await until(`JSON.stringify(${layout}) === ${JSON.stringify(JSON.stringify(expected))}`, 'Tab order inside KedrTM', 20000);
    const moduleTab = `[...document.querySelectorAll('.kedrtm-tab-list [role=tab]')].find(b => b.textContent.trim() === 'Модули')`;
    await evaluate(`(${moduleTab}).click()`);
    await until('document.querySelectorAll(".kedrtm-module-card").length === 6', 'Six module cards', 20000);
    const leftOfSettings = `(() => {
      const modules = (${moduleTab}).getBoundingClientRect();
      const settings = (${moduleTab}).nextElementSibling.getBoundingClientRect();
      return modules.right <= settings.left && modules.top === settings.top;
    })()`;
    const desktop = await evaluate(leftOfSettings);
    await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
    await until(leftOfSettings, 'Modules is left of settings on a narrow screen', 5000);
    if (!desktop || errors.length) throw Error(JSON.stringify({desktop, errors}));
    const fields = ['Диск', 'ОЗУ', 'Зависимости'];
    const protocols = ['AnyTLS', 'SSH-прокси', 'ShadowTLS v3', 'VMess с AlterID > 0'];
    const card = await evaluate(`(() => {
      const compat = document.querySelector('[data-module="compat"]');
      const usage = document.querySelector('.kedrtm-modules-storage progress');
      const feedback = document.querySelector('.kedrtm-tabs > .kedrtm-modules-feedback');
      return {
        title: compat.querySelector('h3').textContent,
        protocols: [...compat.querySelectorAll('.kedrtm-module-protocols li')].map(li => li.textContent),
        fields: [...document.querySelectorAll('.kedrtm-module-card')].map(card => [...card.querySelectorAll('dt')].map(dt => dt.textContent)),
        dependencies: compat.querySelector('dd:last-child').textContent,
        height: compat.getBoundingClientRect().height,
        diskProgress: [usage.value, usage.max, usage.hidden],
        statusInTabs: feedback?.getAttribute('role') === 'status',
        manualRefresh: !![...document.querySelectorAll('.kedrtm-modules button')].find(b => b.textContent === 'Обновить список')
      };
    })()`);
    if (card.title !== 'Расшир. протоколы' || card.dependencies !== 'XRay-Client' ||
        card.height > 230 || !card.statusInTabs || card.manualRefresh ||
        card.diskProgress[2] || !(card.diskProgress[0] > 0 && card.diskProgress[0] <= card.diskProgress[1]) ||
        JSON.stringify(card.protocols) !== JSON.stringify(protocols) ||
        card.fields.some(row => JSON.stringify(row) !== JSON.stringify(fields)))
      throw Error(JSON.stringify(card));
    const uiCases = await evaluate(`(async () => {
      const page = await L.require('routermanager.modules_v4');
      function disk(installed, available, upgrade) {
        const row = { id: 'xray-rust', ram_mib: [12,40], installed, available, upgrade, release_bytes: 1048576 };
        return page.render({modules:[row],job:{phase:'complete'}});
      }
      const old = { 'installed-size': 1048576, version:'1' };
      const fresh = { 'installed-size': 2097152, version:'2' };
      const views = [disk(null, null, false), disk(null, fresh, false), disk(old, null, false), disk(old, fresh, true)];
      const status = views[0].querySelector('.kedrtm-module-dot');
      const failure = page.render({modules:[],index:{phase:'failed',error:'Fixture repository unavailable'}});
      const locked = page.render({modules:[],job:{phase:'failed',
        error:'APK package database is busy. Try again when the other operation finishes.'}});
      return {diskCases:views.map(view => view.querySelector('dd').textContent),
        redDot:status.getAttribute('aria-label') === 'Не установлен' && !status.textContent,
        completion:views[0].tabActions.textContent, failure:failure.tabActions.textContent,
        locked:locked.tabActions.textContent};
    })()`);
    const {diskCases} = uiCases;
    if (!uiCases.redDot || uiCases.completion || uiCases.failure !== 'Ошибка обновления репозиториев' ||
        !uiCases.locked.startsWith('База пакетов APK занята.') ||
        JSON.stringify(diskCases) !== JSON.stringify(['1.0 МиБ', '2.0 МиБ', '1.0 МиБ', '1.0 МиБ → 2.0 МиБ']))
      throw Error(JSON.stringify(uiCases));
    const assets = await evaluate('performance.getEntriesByType("resource").map(entry => entry.name).filter(name => /hub_v121\\.js|modules_v4\\.js/.test(name))');
    if (!assets.some(name => name.includes('hub_v121.js')) || !assets.some(name => name.includes('modules_v4.js')))
      throw Error('Expected KedrTM assets were not loaded');
    const result = { tabs: expected, desktop_left_of_settings: desktop, narrow_left_of_settings:true, module_cards:6,
      fields, protocols, diskCases, cardHeight:card.height, diskProgress:card.diskProgress, rightStatus:card.statusInTabs,
      telegramNotInstalled: await evaluate('!!document.querySelector(\'[data-module="telegram_ws"] .kedrtm-module-dot\')'), assets };
    fs.writeFileSync(labReport((home ? 'home' : 'lab') + '-modules-layout'), JSON.stringify(result,null,2) + '\n');
    console.log(JSON.stringify(result));
    return;
  }
  if (modulesTest) {
    const click = (find, name) => until(`!!(${find})`, name).then(() => evaluate(`(${find}).click()`));
    const tab = `[...document.querySelectorAll('[role=tab]')].find(b => b.textContent.trim() === 'Модули')`;
    const buttons = (selector, text) => `[...document.querySelectorAll(${JSON.stringify(selector)})]
      .find(b => b.textContent.trim() === ${JSON.stringify(text)} && !b.disabled)`;
    const target = '[data-module="xray-rust"]';
    const version = value => `document.querySelector('${target} .kedrtm-module-status')?.textContent === '${value}'`;
    const fixture = '/root/kedrtm-module-fixture/kedrtm-openwrt-qa';
    const selectRepo = n => remote(`${fixture} modules browser-repo ${n}\n`);
    const readModules = () => JSON.parse(remote("ubus call luci.kedrtm modules_read '{}'\n"));
    function latestRelease(releaseVersion) {
      const state = {
        phase: 'idle', checked_at: Math.floor(Date.now() / 1000),
        installed: JSON.parse(remote('cat /etc/kedrtm/package.json\n')).version,
        modules: {version: releaseVersion, arch: 'aarch64_generic', packages: ['kedrtm-module-xray']}
      };
      remote(`mkdir -p /etc/kedrtm/jobs/update
cat > /etc/kedrtm/jobs/update/browser-state.json <<'EOF'
${JSON.stringify(state)}
EOF
mv /etc/kedrtm/jobs/update/browser-state.json /etc/kedrtm/jobs/update/state.json
`);
    }
    async function installFromFixture(release, action) {
      const payload = JSON.stringify({module: 'xray-rust', action, version: release});
      const job = JSON.parse(remote(`apk update >/dev/null
ubus call luci.kedrtm module_action '${payload}'
`));
      for (let i = 0; i < 45 && job.id; i++) {
        const status = readModules().job;
        if (status?.id === job.id && status.phase === 'complete') return;
        if (status?.id === job.id && status.phase === 'failed') throw Error(JSON.stringify(status));
        await wait(500);
      }
      throw Error('Fixture package operation did not succeed: ' + JSON.stringify(job));
    }
    const header = 'document.querySelector(".kedrtm-header-actions .kedrtm-update button")';
    const links = 'document.querySelector(".kedrtm-modules a[href*=releases], .kedrtm-modules a[href*=RUST-MODULES]")';
    const badge = `document.querySelector('${target} .kedrtm-module-update')`;
    latestRelease('0.4.1-r2');
    selectRepo('r1');
    await click(tab, 'Modules tab');
    await until(`!!document.querySelector('${target} .kedrtm-module-dot') && !(${links})`, 'Missing module has no APK links');
    await installFromFixture('0.4.1-r1', 'install');
    await until(version('0.4.1-r1'), 'xray-rust installed');
    await until(`(${badge})?.textContent.includes('0.4.1-r2')`, 'Newer GitHub version shown');
    await until(`(${header})?.hidden === false && !(${links})`, 'Update is offered in the header');
    const headerOrder = await evaluate(`(${header}).getBoundingClientRect().right <=
      document.querySelector('.kedrtm-power-switch').getBoundingClientRect().left`);
    if (!headerOrder) throw Error('Update should be to the left of the power switch');
    selectRepo('r2');
    await installFromFixture('0.4.1-r2', 'update');
    await until(version('0.4.1-r2'), 'xray-rust updated');
    await until(`!(${badge}) && (${header})?.hidden`, 'Equal release does not offer an update');
    latestRelease('0.4.1-r1');
    await until(`!(${badge}) && (${header})?.hidden`, 'Local newer version has no downgrade');
    await click(buttons(target + ' button', 'Удалить'), 'Request deletion');
    await click(buttons('#modal_overlay button', 'Удалить'), 'Confirm deletion');
    await until(`!!document.querySelector('${target} .kedrtm-module-dot')`, 'xray-rust removed');
    const sizes = await evaluate(`[...document.querySelectorAll('${target} dd')].map(n => n.textContent)`);
    if (sizes.length !== 3 || !/^\d+(\.\d+)? МиБ$/.test(sizes[0]) || !sizes[1].includes('МиБ') || sizes[2] !== 'Нет' || errors.length)
      throw Error(JSON.stringify({ sizes, errors }));
    const protectedModules = ['amnezia', 'zapret', 'warp'];
    remote(`${fixture} modules browser-seed\n`);
    const methodsTab = 'document.querySelector("[role=tab]")';
    for (const id of protectedModules) {
      const mod = `[data-module="${id}"]`;
      await click(methodsTab, 'Leave Modules after fixture setup');
      await click(tab, 'Read active module blockers');
      const guarded = buttons(mod + ' button', 'Удалить');
      await until(`!!(${guarded})?.title`, 'Configured module offers guidance');
      await evaluate(`(${guarded}).click()`);
      await click(buttons('#modal_overlay button', 'К прокси'), 'Go to the affected proxy');
      const card = `[...document.querySelectorAll('.kedrtm-method-card')].find(card => card.querySelector('h4')?.textContent.trim() === 'QA ${id}')`;
      const stop = `(${card})?.querySelector('[data-method-action=stop-method]:enabled')`;
      await click(stop, 'Stop the selected method');
      await click(buttons('#modal_overlay button', 'Остановить'), 'Confirm individual stop');
      await until(`!!(${card}) && !(${card}).querySelector('[data-method-action=stop-method]')`, 'Method is disabled');
      await click(tab, 'Check that the module is removable');
      await until(`!!(${guarded}) && !(${guarded}).title`, 'Removal protection cleared');
      await evaluate(`(${guarded}).click()`);
      await click(buttons('#modal_overlay button', 'Удалить'), 'Remove the released module');
      await until(`!!document.querySelector('${mod} .kedrtm-module-dot')`, 'Released package removed');
    }
    selectRepo('missing');
    try {
      await click(methodsTab, 'Leave Modules before repository failure');
      await click(tab, 'Show GitHub packages with a missing APK repository');
      await until(`!!document.querySelector('${target}') && !(${links}) && !document.querySelector('.kedrtm-modules-feedback.error')`,
        'Module status remains available with a missing APK repository');
      if (readModules().index) throw Error('The Modules tab launched a repository refresh');
    } finally {
      selectRepo('r2');
    }
    await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    const fit = await evaluate('document.querySelector(".kedrtm-modules-grid").scrollWidth <= document.querySelector(".kedrtm-modules-grid").clientWidth + 1');
    if (!fit) throw Error('Modules tab overflows on mobile');
    if (errors.length) throw Error(JSON.stringify(errors));
    const report = { header_update: true, apk_repo_independent: true, no_downgrades: true, install: true, update: true, remove: true,
      stopped_and_removed: protectedModules, sizes, mobile_width: 390 };
    fs.writeFileSync(labReport('lab-modules-browser'), JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify(report));
    return;
  }
  if (rustFresh) {
    const fixture = '/tmp/kedrtm-fresh-qa/kedrtm-openwrt-qa';
    const read = method => JSON.parse(remote(`ubus call luci.kedrtm ${method} '{}'\n`));
    const before = JSON.parse(remote(`${fixture} before\n`));
    const activationButton = label => `[...document.querySelectorAll('[data-activation] button')]
      .find(button => button.textContent.trim() === ${JSON.stringify(label)} && !button.disabled)`;
    const turnOn = activationButton('Включить KedrTM');
    const confirm = activationButton('Интернет работает');
    const modal = `[...document.querySelectorAll('.modal button')]
      .find(button => button.textContent.trim() === 'Включить' && !button.disabled)`;
    await until(`!!(${turnOn})`, 'Fresh activation offer');
    await evaluate(`(${turnOn}).click()`);
    await until(`!!(${modal})`, 'Fresh activation preview');
    await evaluate(`(${modal}).click()`);
    await until(`!!(${confirm})`, 'Fresh activation confirmation');
    const flows = JSON.parse(remote(`ip netns exec kf_client ${fixture} client\n`));
    await evaluate(`(${confirm}).click()`);
    await until(`document.querySelector('[data-activation]')?.textContent.includes('KedrTM включён')`,
      'Fresh activation committed');
    const after = read('routing_read');
    if (!after.core.capture_applied || !after.core.dns_owned || !after.core.desired_policy_matches ||
        read('power_status').phase !== 'enabled' || errors.length) {
      throw Error('Fresh activation failed after confirmation: ' + JSON.stringify({ core: after.core, errors }));
    }
    const report = { before, flows, generation: after.core.generation, revision: after.revision,
      confirmedInBrowser: true, captureApplied: after.core.capture_applied, runtimeErrors: errors };
    fs.writeFileSync(labReport('lab-rust-fresh-browser'), JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify(report));
    return;
  }
  if (rustTransition) {
    const read = method => JSON.parse(remote(`ubus call luci.kedrtm ${method} '{}'` + '\n'));
    const route = () => read('routing_read');
    const catalog = 'list_alpha';
    const extra = 'm_333333333333';
    const card = `document.querySelector('[data-catalog-chain="${catalog}"]')`;
    const tile = `${card}?.querySelector('[data-proxy-id="${extra}"]')`;
    const apply = "document.querySelector('[data-save-routes]')";
    const before = route();
    if (!before.core.capture_applied || !before.core.desired_policy_matches) throw Error('Rust core is not active');
    const upstream = read('dns_read');
    const rpcContract = remote("ubus -v list luci.kedrtm\n");
    if (!rpcContract.includes('"method_remove_preview"') || !rpcContract.includes('"rule_sync_status"'))
      throw Error('Rust LuCI RPC object is incomplete');
    const loaded = `!!${card}?.querySelector('.kedrtm-chain-header')`;
    await call('Page.bringToFront');
    await until(loaded, 'First tab loaded');
    const { targetId } = await call('Target.createTarget', { url: 'about:blank' });
    const { sessionId: second } = await call('Target.attachToTarget', { targetId, flatten: true });
    try {
      await call('Page.enable', {}, second);
      await call('Runtime.enable', {}, second);
      await call('Page.navigate', { url: base + '/cgi-bin/luci/admin/services/KedrTM' }, second);
      await call('Page.bringToFront', {}, second);
      await until(loaded, 'Second tab loaded', 90000, second);
      console.log('Lab UI: both tabs loaded the same routing revision');
      const addProxy = async () => {
        await call('Page.bringToFront');
        const target = await point(`${card}.querySelector('.kedrtm-chain-header')`);
        const source = await point(`document.querySelector('[data-method-id="${extra}"][data-proxy-drag] h4 span')`);
        await begin(source,target);
        await mouse('mouseReleased',target);
      };
      const applyRoutes = async () => {
        await evaluate('new Promise(resolve => setTimeout(resolve, 0))');
        await evaluate(`${apply}.scrollIntoView({block:'nearest'})`);
        const target = await point(apply);
        await mouse('mouseMoved', target);
        await mouse('mousePressed', target, true);
        await mouse('mouseReleased', target);
      };
      await addProxy();
      await until(`!!${tile} && !${apply}.disabled`, 'Draft route with third proxy');
      console.log('Lab UI: drag staged a local draft');
      if (route().revision !== before.revision) throw Error('The draft modified saved policy');
      const clickTab = index => `document.querySelectorAll('[role=tab]')[${index}].click()`;
      await call('Page.bringToFront', {}, second);
      await evaluate(clickTab(2), second);
      await until("!!document.querySelector('.kedrtm-dns-settings [name=block_quic]')", 'DNS settings', 90000, second);
      await evaluate(`(() => {
        document.querySelector('.kedrtm-dns-settings [name=block_quic]').click();
        document.querySelector('[data-edit=dns]').click();
      })()`, second);
      await until(`document.querySelector('.kedrtm-dns-settings')?.textContent.includes('Настройки применены')`,
        'Second tab DNS applied', 95000, second);
      const later = route();
      if (later.revision === before.revision || !later.core.desired_policy_matches ||
          read('dns_read').block_quic === upstream.block_quic) throw Error('The independent DNS job was not applied');
      console.log('Lab UI: the second tab applied a DNS policy');
      await call('Page.bringToFront');
      await applyRoutes();
      await until(`document.querySelector('.kedrtm-routing-status')?.textContent.includes('Политика изменилась')`,
        'Stale first tab asks to reload');
      if (route().revision !== later.revision || !await evaluate(`!!${tile}`))
        throw Error('Stale routing draft changed the saved policy or disappeared');

      await evaluate('window.kedrtmQaPreviousDocument = true');
      await call('Page.reload');
      await until(`!window.kedrtmQaPreviousDocument && ${loaded} && !${tile}`, 'First tab reloaded');
      await addProxy();
      await until(`!!${tile} && !${apply}.disabled`, 'Draft staged against current revision');
      await applyRoutes();
      await until(`document.querySelector('.kedrtm-routing-status')?.textContent.includes('Настройки применены')`,
        'Routing job applied', 95000).catch(async error => {
          const visibleStatus = await evaluate(`document.querySelector('.kedrtm-routing-status')?.textContent`);
          throw Error(`${error.message}. LuCI status: ${visibleStatus || 'empty'}`);
        });
      const committed = route();
      if (committed.revision === later.revision || !committed.core.desired_policy_matches ||
          committed.categories.find(item => item.id === catalog)?.tcp.failover?.at(-1) !== extra)
        throw Error('Saved chain differs from the browser');
      await evaluate(`document.querySelector('[data-method-id="${extra}"] [data-method-action=edit]').click()`);
      const name = "document.querySelector('.modal [data-field=label]')";
      await until(`!!${name} && !document.querySelector('[data-save-method]')?.disabled`, 'Proxy editor');
      await evaluate(`(() => {
        ${name}.value = 'Fixture SOCKS edited';
        ${name}.dispatchEvent(new Event('input', {bubbles:true}));
        document.querySelector('[data-save-method]').click();
      })()`);
      await until(`document.querySelector('[data-method-id="${extra}"] h4')?.textContent.includes('Fixture SOCKS edited')`,
        'Updated proxy displayed');
      await evaluate(clickTab(3));
      await until("document.querySelector('.kedrtm-tabs #live')?.textContent === 'Наблюдение активно'",
        'Rust journal live');
      const report = { draftPersistedOnlyInTab: true, staleRevisionChecked: true,
        dnsRevision: later.revision, appliedRevision: committed.revision, proxyEdited: true,
        journal: 'live', errors };
      if (errors.length) throw Error(JSON.stringify(report));
      fs.writeFileSync(labReport('lab-rust-transition-browser'), JSON.stringify(report, null, 2) + '\n');
      console.log(JSON.stringify(report));
    } finally {
      await call('Target.closeTarget', { targetId }).catch(() => {});
    }
    return;
  }
  if (stableDragTest) {
    await call('Emulation.setDeviceMetricsOverride', {width:1440,height:1400,deviceScaleFactor:1,mobile:false});
    await until("!!document.querySelector('[data-catalog-chain] .kedrtm-drag-rule[draggable=true]')", 'Draggable rule cards');
    await evaluate(`(() => {
      const rules=()=>[...document.querySelectorAll('[data-catalog-chain]')];
      const cards=[...document.querySelectorAll('.kedrtm-proxy-grid [data-proxy-drag], .kedrtm-proxy-strip [draggable=true]')];
      const tileOrder=rule=>[...rule.querySelectorAll('[data-proxy-id]')].map(tile=>tile.dataset.proxyId);
      const pairs=rules().filter(rule=>rule.querySelectorAll('[data-proxy-id][data-proxy-drag], li[draggable=true]').length>=2)
        .flatMap(rule=>cards.filter(card=>!tileOrder(rule).includes(card.dataset.methodId)).map(card=>({rule,card})));
      const {rule,card}=pairs.find(({rule,card})=>rule.getBoundingClientRect().bottom<innerHeight &&
        card.getBoundingClientRect().right<=card.parentElement.getBoundingClientRect().right) || {};
      if(!rule||!card) throw Error('No visible rule and unused proxy to test');
      const catalog=rule.dataset.catalogChain, proxy=card.dataset.methodId;
      const chain=()=>rules().find(item=>item.dataset.catalogChain===catalog);
      window.dragQA={chain, tileOrder, proxy, source:card, initial:tileOrder(rule), rules};
    })()`);
    const destination=await point("dragQA.chain().querySelector('.kedrtm-chain-header')");
    await begin(await point("dragQA.source.querySelector('h4 span')"),destination);
    await mouse('mouseReleased',destination);
    const assigned=await evaluate("dragQA.tileOrder(dragQA.chain()).at(-1)===dragQA.proxy && !document.querySelector('[data-reset-routes]').disabled");
    if(!assigned)throw Error('Dragging from the installed proxy strip failed');
    const priority=await point("dragQA.chain().querySelector('[data-proxy-id] a')");
    await begin(await point("[...dragQA.chain().querySelectorAll('[data-proxy-id] a')].at(-1)"),priority);
    await mouse('mouseReleased',priority);
    const reordered=await evaluate("dragQA.tileOrder(dragQA.chain())[0]===dragQA.proxy");
    if(!reordered)throw Error('Dragging within the installed proxy chain failed');
    await wait(80);
    const reset=await evaluate(`(async () => {
      document.querySelector('[data-reset-routes]').click();
      await new Promise(resolve=>setTimeout(resolve,80));
      return JSON.stringify(dragQA.tileOrder(dragQA.chain()))===JSON.stringify(dragQA.initial);
    })()`);
    const ruleSet=await evaluate(`(() => {
      const [source, displaced]=dragQA.rules();
      Object.assign(dragQA,{ruleSource:source, displaced, events:[]});
      for(const name of ['dragenter','dragleave','dragover','drop','dragend'])document.addEventListener(name,event=>
        dragQA.events.push({name, rule:event.target.closest('[data-catalog-chain]')?.dataset.catalogChain,
          x:event.clientX,y:event.clientY,effect:event.dataTransfer.dropEffect,cancelled:event.defaultPrevented}));
      return [source.dataset.catalogChain,displaced.dataset.catalogChain];
    })()`);
    await begin(await point("dragQA.ruleSource.querySelector('.kedrtm-drag-rule')"),await point('dragQA.displaced'));
    const previewed=await evaluate(`(() => {
      dragQA.animation=dragQA.displaced.getAnimations()[0];
      return !!dragQA.animation && dragQA.ruleSource.style.order && dragQA.rules()[0]===dragQA.ruleSource;
    })()`);
    if(!previewed)throw Error('Rule did not animate while keeping its drag source attached');
    const hover=await point('dragQA.ruleSource');
    for(let index=0;index<12;index++) {
      await mouse('mouseMoved',{x:hover.x+(index%2?-11:11),y:hover.y},true);
      await wait(17);
    }
    const settled=await evaluate("dragQA.animation.playState==='finished' && !dragQA.displaced.getAnimations().length");
    await mouse('mouseReleased',hover);
    const committed=await evaluate(`dragQA.rules().slice(0,2).map(card=>card.dataset.catalogChain).join()===${JSON.stringify(ruleSet.slice().reverse().join())}`);
    if(!reset||!settled||!committed||errors.length) {
      const debug=await evaluate(`({order:dragQA.rules().slice(0,3).map(card=>card.dataset.catalogChain),
        hit:document.elementFromPoint(${hover.x},${hover.y})?.closest('[data-catalog-chain]')?.dataset.catalogChain,
        events:dragQA.events.slice(-12)})`);
      throw Error('Drag/reset or motion check failed: '+JSON.stringify({reset,settled,committed,ruleSet,hover,debug,errors}));
    }
    const result={assigned,reordered,reset,animationFinishedDuringPointerMotion:settled,ruleOrderCommitted:committed};
    fs.writeFileSync(labReport((home?'home':'lab')+'-stable-drag-browser'),JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result));
    return;
  }
  if (methodLifecycleTest) {
    const snapshot = () => JSON.parse(remote(fixture('method-lifecycle')));
    const before = snapshot();
    const label = JSON.stringify('QA Method lifecycle ' + Date.now());
    const card = `[...document.querySelectorAll('.kedrtm-method-card')].find(node => node.querySelector('h4')?.textContent === ${label})`;
    await until("!!document.querySelector('.kedrtm-add-method')", 'Method cards');
    const start = Date.now();
    await evaluate("document.querySelector('.kedrtm-add-method').click()");
    await until("!!document.querySelector('.kedrtm-method-editor')", 'Method editor');
    await evaluate(`(() => {
      const editor = document.querySelector('.kedrtm-method-editor');
      const kind = editor.querySelector('[data-field=kind]');
      kind.value = 'zapret';
      kind.dispatchEvent(new Event('change', {bubbles: true}));
      editor.querySelector('[data-field=label]').value = ${label};
      editor.querySelector('[data-save-method]').click();
    })()`);
    await until(`!!(${card})?.querySelector('[data-method-action=start]')`, 'Method saved', 45000);
    const saved = Date.now();
    await evaluate(`(${card}).querySelector('[data-method-action=start]').click()`);
    await until(`(${card})?.querySelector('.kedrtm-method-dot')?.dataset.up === 'true'`, 'Method running', 90000);
    const running = Date.now();
    await evaluate(`(${card}).querySelector('[data-method-action=remove]').click()`);
    const remove = "[...document.querySelectorAll('#modal_overlay button')].find(button => button.textContent === 'Остановить и удалить' && !button.disabled)";
    await until(`!!(${remove})`, 'Stop and remove confirmation', 45000);
    await evaluate(`(${remove}).click()`);
    await until(`!!document.querySelector('.kedrtm-add-method') && !(${card}) && !document.body.classList.contains('modal-overlay-active')`, 'Method removed', 90000);
    const after = snapshot();
    if (JSON.stringify(before) !== JSON.stringify(after) || errors.length)
      throw Error('Method lifecycle changed the source owner or raised a browser error');
    const result = {createMs: saved - start, startupMs: running - saved, removeMs: Date.now() - running,
      removalStoppedOnlyTestMethod: true, corePid: before.core_pid, sourceRestored: true, errors};
    fs.writeFileSync(labReport('lab-method-lifecycle'), JSON.stringify(result, null, 2) + '\n');
    console.log(JSON.stringify(result));
    return;
  }
  if (journalActionsTest) {
    const journalTab = "[...document.querySelectorAll('[role=tab]:not([hidden])')].find(node=>node.textContent==='Журнал')";
    await until(`!!(${journalTab})`, 'Enabled Journal module');
    await evaluate(`(${journalTab}).click()`);
    const reporting = "['Наблюдение активно','Есть предупреждения','Нет связи'].includes(document.querySelector('.kedrtm-tabs #live')?.textContent)";
    await until(reporting, 'Journal status in tab bar');
    await until("!!document.querySelector('.router-panel link[rel=stylesheet]')?.sheet", 'Journal stylesheet');
    const result=await evaluate(`(() => {
      const style = document.querySelector('.router-panel link[rel=stylesheet]');
      const currentStyle = new URL(style.href).searchParams.get('v') === L.env.resource_version;
      const navigation=document.querySelector('.kedrtm-tabs'), group=navigation.querySelector('.kedrtm-journal-actions');
      const live=group.querySelector('#live'), panel=document.querySelector('.router-panel'), pause=panel.querySelector('#pause');
      const aligned=group.getBoundingClientRect().left>=navigation.querySelector('[role=tablist]').getBoundingClientRect().right;
      const onlyOne=document.querySelectorAll('#live').length===1 && !panel.querySelector('.panel-header').getClientRects().length;
      const controlsBelow=pause.getBoundingClientRect().top>=navigation.getBoundingClientRect().bottom;
      const noUnusedControls=!group.querySelector('#about') && !panel.querySelector('#about,#reset');
      const filters=[...panel.querySelectorAll('.filters .search,.filters select:not([hidden])')];
      const compactFilters=filters.length===7 && filters.every(el=>el.offsetHeight===34 && el.offsetTop===filters[0].offsetTop);
      const refresh=panel.querySelector('#refresh'), initial=refresh.value, width=refresh.offsetWidth;
      const stableWidth=[...refresh.options].every(option=>{
        refresh.value=option.value;
        return refresh.offsetWidth===width;
      });
      refresh.value=initial;
      pause.click();
      const statusFollowsPause=live.textContent==='На паузе';
      document.querySelector('[role=tab]').click();
      const hiddenOnMethods=!group.isConnected;
      [...document.querySelectorAll('[role=tab]')].find(node=>node.textContent==='Журнал').click();
      const restored=navigation.querySelector('.kedrtm-journal-actions')===group;
      pause.click();
      return {currentStyle,aligned,onlyOne,controlsBelow,noUnusedControls,compactFilters,stableWidth,statusFollowsPause,hiddenOnMethods,restored};
    })()`);
    await until(reporting, 'Journal resumes after switching tabs');
    await call('Emulation.setDeviceMetricsOverride', {width:390,height:844,deviceScaleFactor:1,mobile:true});
    result.mobile=await evaluate(`(() => {
      const nav=document.querySelector('.kedrtm-tabs').getBoundingClientRect();
      const controls=document.querySelector('.kedrtm-journal-actions').getBoundingClientRect();
      return controls.left>=nav.left && controls.right<=nav.right && controls.bottom<=nav.bottom;
    })()`);
    if(!Object.values(result).every(Boolean) || errors.length)
      throw Error('Journal tab actions failed: '+JSON.stringify({result,errors}));
    result.liveStatus=await evaluate("document.querySelector('.kedrtm-tabs #live').textContent");
    fs.writeFileSync(labReport(home?'home-journal-actions':'lab-journal-actions'), JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result));return;
  }
  if (profileTest) {
    const profileId = process.env.KEDRTM_QA_AWG_METHOD;
    if (!profileId || !/^[a-zA-Z0-9_-]+$/.test(profileId)) throw Error('Set KEDRTM_QA_AWG_METHOD to the test WireGuard method ID');
    const profileSelector = '[data-method-id="' + profileId + '"]';
    await until(`!!document.querySelector(${JSON.stringify(profileSelector)})`, 'WireGuard method');
    await evaluate(`(() => {
      const card=document.querySelector(${JSON.stringify(profileSelector)});
      card.querySelector('[data-method-action=edit]').click();
    })()`);
    const editor = "document.querySelector('.modal textarea[data-field=profile-text]')";
    await until(`!${editor}?.disabled && /^[ \\t]*Endpoint[ \\t]*=/mi.test(${editor}?.value || '')`, 'Saved WireGuard profile');
    const result = await evaluate(`(() => {
      const text=${editor}, keys=text.value.split(/\\r?\\n/).filter(line=>/^\\s*(PrivateKey|PresharedKey|HeaderProtectionKey)\\s*=/i.test(line));
      const protectedKeysMasked=keys.length>0 && keys.every(line=>line.endsWith('<saved>'));
      const endpoint='192.0.2.1:51820';
      text.value=text.value.replace(/^[ \\t]*Endpoint[ \\t]*=.*$/mi, 'Endpoint = '+endpoint);
      text.dispatchEvent(new Event('input', {bubbles:true}));
      const editableDraft=text.value.includes(endpoint) && !document.querySelector('[data-save-method]').disabled;
      document.querySelector('.modal .kedrtm-modal-close').click();
      return {savedProfileLoaded:true, protectedKeysMasked, editableDraft,
          draftDiscarded:!document.body.classList.contains('modal-overlay-active')};
    })()`);
    if (!Object.values(result).every(Boolean) || errors.length) throw Error('Profile editor exposed keys or failed in the browser');
    fs.writeFileSync(labReport(home ? 'home-awg-profile-editor' : 'lab-awg-profile-editor'), JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result)); return;
  }
  if (cardsTest) {
    await until('!!document.querySelector(".kedrtm-method-grid") && !!document.querySelector("link[data-kedrtm-style]")?.sheet', 'Routing cards');
    if (await evaluate('!!document.querySelector(".kedrtm-proxy-strip")')) {
      const result = await evaluate(`(async () => {
        const tabs = [...document.querySelectorAll('[role=tab]')].map(tab => tab.textContent);
        const strip = document.querySelector('.kedrtm-proxy-strip');
        const cards = [...strip.querySelectorAll('[data-method-id]')];
        const rules = [...document.querySelectorAll('[data-catalog-chain]')];
        const captions = rules.map(rule=>rule.querySelector('.kedrtm-chain-header h4').textContent.trim());
        const services = ${manualDistributionTest || draftRemovalTest || headerRouteStatusTest} ? ['YouTube','Telegram'] : ['Streaming / YouTube','Messaging / Telegram'];
        const sourceGroups = Object.fromEntries(services.map(label=>[label,captions.filter(title=>title===label).length]));
        const shape = id => document.querySelector('[data-catalog-chain="'+id+'"] .kedrtm-chain-header h4 svg path')?.getAttribute('d');
        const category = shape('${manualDistributionTest || draftRemovalTest || headerRouteStatusTest ? 'catalog_category_cdn_not_cn' : 'catalog_category_ai_not_cn'}');
        const custom = rules.find(rule=>rule.dataset.catalogChain.startsWith('list_'));
        const distinctRules = new Set(captions).size===captions.length && Object.values(sourceGroups).every(count=>count===1);
        const ruleIcons = !!category && category===shape('russia_inside') && !!custom &&
          category!==custom.querySelector('.kedrtm-chain-header h4 svg path')?.getAttribute('d');
        const icon = node => node?.namespaceURI === 'http://www.w3.org/2000/svg';
        const addProxy = strip.closest('section')?.querySelector('.kedrtm-add-proxy') || strip.querySelector('.kedrtm-add-proxy');
        const management = !!addProxy && cards.every(card =>
          card.querySelector('[data-method-action=edit]') && card.querySelector('[data-method-action=remove]'));
        const svg = cards.length > 0 && rules.length > 0 && cards.every(card => icon(card.querySelector('h4 svg'))) &&
          rules.every(rule => icon(rule.querySelector('h4 svg')) || rule.querySelector('h4 img[src^="data:image/webp"]'));
        const horizontal = getComputedStyle(strip).display === 'flex' &&
          !!(strip.compareDocumentPosition(rules[0]) & Node.DOCUMENT_POSITION_FOLLOWING);
        const addRule = document.querySelector('[data-add-rule]');
        const board = addRule?.parentElement;
        const compactRules = !addRule || (board.lastElementChild === addRule && addRule.textContent === 'Добавить правило' &&
          icon(addRule.querySelector('svg')) && !board.querySelector('select,input[type=search],.kedrtm-chain-pager') &&
          rules.every(rule => icon(rule.querySelector('.kedrtm-rule-settings svg')) &&
            getComputedStyle(rule.querySelector('.kedrtm-chain-header')).backgroundImage === 'none' && !rule.textContent.includes('null')));
        let sourceSettings = !${distinctRulesTest}, noDuplicatesInPicker = true;
        if (${distinctRulesTest}) {
          board.querySelector('[data-catalog-chain=youtube] .kedrtm-rule-settings').click();
          const dialog = document.querySelector('.modal');
          const sections = [...dialog.querySelectorAll('.kedrtm-route-details > summary')].map(row=>row.textContent);
          sourceSettings = sections.length > 1 && ['Внешний список','Локальный список Zapret','Пользовательский список Zapret']
            .every(name=>sections.some(title=>title.includes(name)));
          [...dialog.querySelectorAll('button')].find(item=>item.textContent==='Отмена')?.click();
        }
        let picked = null, settings = !addRule;
        if (addRule) {
          addRule.click();
          const picker = document.querySelector('.modal [data-pick-rule-search]');
          if (${distinctRulesTest} && picker) {
            const search = value => {
              picker.value = value;
              picker.dispatchEvent(new Event('input', {bubbles:true}));
            };
            for (const [label, id] of [['YouTube','youtube'], ['Telegram','telegram']]) {
              search(label);
              noDuplicatesInPicker &&= !document.querySelector('.modal [data-pick-rule^=' + id + ']');
            }
            search('');
          }
          const summary = document.querySelector('.modal .kedrtm-rule-collection summary');
          summary?.click();
          for (let i = 0; summary && !document.querySelector('.modal [data-pick-rule]') && i < 120; i++)
            await new Promise(resolve => requestAnimationFrame(resolve));
          const choice = document.querySelector('.modal [data-pick-rule]');
          const id = choice?.dataset.pickRule;
          choice?.click();
          if (id) picked = document.querySelector('[data-catalog-chain="' + CSS.escape(id) + '"]');
          picked?.querySelector('.kedrtm-rule-settings').click();
          const dialog = document.querySelector('.modal');
          const quicMode = dialog?.querySelector('select[name=quic_mode]');
          settings = quicMode?.value === 'auto' &&
            Array.from(quicMode.options, option => option.textContent).join('/') === 'Авто/Выкл/Вкл' &&
            dialog.textContent.includes('DNS для соединений');
          [...(dialog?.querySelectorAll('button') || [])].find(item=>item.textContent==='Отмена')?.click();
        }
        const source = cards.find(card => card.draggable &&
          (!${zapretLogoTest} || card.querySelector('.kedrtm-kind')?.textContent === 'zapret') && (picked || rules.some(rule =>
          rule.querySelector('[data-add-proxy]:enabled') &&
          rule.querySelector('option[value="' + CSS.escape(card.dataset.methodId) + '"]'))));
        const id = source?.dataset.methodId;
        const eligible = rule => rule.querySelector('[data-add-proxy]:enabled') &&
          rule.querySelector('option[value="' + CSS.escape(id) + '"]');
        const target = source && (picked || rules.find(eligible));
        let dropped = false, reset = false, zapretLogo = !${zapretLogoTest};
        if (target) {
          const chain = () => document.querySelector('[data-catalog-chain="' + CSS.escape(target.dataset.catalogChain) + '"]');
          const selector = '[data-proxy-status="' + CSS.escape(id) + '"]';
          const transfer = new DataTransfer();
          const drag = name => new DragEvent(name, {bubbles:true, cancelable:true, dataTransfer:transfer});
          source.dispatchEvent(drag('dragstart'));
          target.dispatchEvent(drag('dragover'));
          const highlighted = target.classList.contains('kedrtm-drop-target');
          target.dispatchEvent(drag('drop'));
          source.dispatchEvent(drag('dragend'));
          dropped = highlighted && !!chain().querySelector('li:last-child ' + selector);
          if (${zapretLogoTest}) {
            const glyphs = [source, chain().querySelector('li:last-child')].map(card=>card?.querySelector('svg[data-service-logo=zapret]'));
            const gradient = svg=>svg?.querySelector('linearGradient');
            zapretLogo = glyphs.every(svg=>icon(svg) && svg.getAttribute('viewBox') === '0 0 32 32' &&
              [...svg.querySelectorAll('stop')].map(stop=>stop.getAttribute('stop-color')).join(',') === '#0099FF,#0078D4' &&
              svg.querySelector('path').getAttribute('fill') === 'url(#' + gradient(svg).id + ')' &&
              svg.querySelectorAll('path')[1]?.getAttribute('fill') === 'white') && gradient(glyphs[0]).id !== gradient(glyphs[1]).id;
          }
          document.querySelector('[data-reset-routes]')?.click();
          reset = !chain().querySelector(selector);
        }
        return {tabs, proxies:cards.length, visibleRules:rules.length, management, svg, horizontal, dropped, reset,
          compactRules, pickedRule:!addRule || !!picked, settings, zapretLogo, distinctRules, ruleIcons, sourceGroups,
          sourceSettings, noDuplicatesInPicker};
      })()`);
      if (await evaluate('!!document.querySelector("[data-add-rule]")')) {
        await evaluate(`document.querySelector('[data-add-rule]').click();
          [...document.querySelectorAll('.modal button')].find(item=>item.textContent==='Создать правило').click()`);
        const placeholder = manualDistributionTest || draftRemovalTest || headerRouteStatusTest ? 'Название правила' : 'Тип / Сервис';
        await until("!!document.querySelector('.modal textarea') && !!document.querySelector('.modal input[placeholder=\""+placeholder+"\"]')",
          'Create rule from proxy tab');
        await evaluate("[...document.querySelectorAll('.modal button')].find(item=>item.textContent==='Отмена').click()");
        result.createRule = true;
      } else {
        await evaluate("[...document.querySelectorAll('[role=tab]')].find(tab=>tab.textContent==='Правила').click()");
      }
      await until("!!document.querySelector('.kedrtm-catalog-own :is(.kedrtm-rule-editor-title,.kedrtm-selected-rule-icon) .kedrtm-item-icon') && !!document.querySelector('.kedrtm-catalog-own [data-sync-status]')", 'Rules editor and icon');
      result.ruleEditor = await evaluate("document.querySelectorAll('[data-rule-pick]').length || document.querySelector('.kedrtm-catalog-own select').options.length");
      await evaluate("document.querySelector('[role=tab]').click()");
      await call('Emulation.setDeviceMetricsOverride', {width:390,height:844,deviceScaleFactor:1,mobile:true});
      result.mobile = await evaluate(`(() => {
        const strip = document.querySelector('.kedrtm-proxy-strip');
        const root = document.querySelector('.kedrtm');
        return strip.scrollWidth > strip.clientWidth && root.scrollWidth <= root.clientWidth + 1;
      })()`);
      if (proxyLatencyTest) {
        await until(`[...document.querySelectorAll('[data-proxy-latency]')].some(node=>/^\\d+ мс$/.test(node.textContent))`,
          'Live proxy latency');
        result.probes = await evaluate(`(() => {
          const strip = document.querySelector('.kedrtm-proxy-strip');
          const cards = [...strip.querySelectorAll('[data-method-id]')];
          const latencyCards = cards.filter(card => card.querySelector('[data-proxy-latency]'));
          const latencies = latencyCards.map(card => card.querySelector('[data-proxy-latency]'));
          const board = document.querySelector('.kedrtm-catalog-cards');
          const tiles = [...board.querySelectorAll('.kedrtm-method-card-compact')];
          const footerPlacement = !board.querySelector('[data-proxy-latency]') && latencies.every((node, index) => {
            const text = node.getBoundingClientRect(), card = latencyCards[index].getBoundingClientRect();
            return text.left - card.left <= 20 && card.bottom - text.bottom <= 20;
          });
          const compactLayout = tiles.length > 0 && tiles.every(tile => {
            const button = tile.querySelector('[data-method-action=detach]'), badge = tile.querySelector('.kedrtm-kind');
            const bounds = tile.getBoundingClientRect(), cross = button.getBoundingClientRect();
            return tile.querySelectorAll('button').length === 1 && !!badge &&
              tile.querySelector('h4').getBoundingClientRect().bottom <= badge.getBoundingClientRect().top &&
              Math.abs(cross.top + cross.bottom - bounds.top - bounds.bottom) <= 2;
          });
          strip.scrollLeft = 0;
          const wheel = !strip.dispatchEvent(new WheelEvent('wheel', {deltaY:80, cancelable:true})) && strip.scrollLeft > 0;
          const statusTones = [...new Set(tiles.map(tile=>tile.querySelector('[data-proxy-status]').dataset.tone))];
          return {footerPlacement, compactLayout, wheel, statusTones,
            latencyLabels: latencies.map(node=>node.textContent)};
        })()`);
        const probes = result.probes;
        if (!probes.footerPlacement || !probes.compactLayout || !probes.wheel || !probes.statusTones.some(tone=>tone!=='unknown'))
          throw Error('Installed latency display, status or wheel failed: ' + JSON.stringify(probes));
      }
      if (distributionToolsTest) {
        const tools = await evaluate(`(async () => {
          const proxyTitle = document.querySelector('#kedrtm-proxy-heading');
          const boardTitle = document.querySelector('#kedrtm-distribution-heading');
          const addProxy = proxyTitle.parentElement.querySelector('.kedrtm-add-proxy');
          const strip = document.querySelector('.kedrtm-proxy-strip');
          const edit = strip.querySelector('[data-method-action=edit]');
          const header = proxyTitle.textContent === 'Прокси' && boardTitle.textContent === 'Распределение' &&
            !strip.contains(addProxy) && addProxy.offsetWidth === edit.offsetWidth && addProxy.offsetHeight === edit.offsetHeight &&
            addProxy.getBoundingClientRect().left > proxyTitle.getBoundingClientRect().right;
          const search = boardTitle.parentElement.querySelector('[data-distribution-search]');
          const filter = boardTitle.parentElement.querySelector('[data-distribution-filter]');
          const order = boardTitle.parentElement.querySelector('[data-distribution-order]');
          const set = (node, value, event = 'change') => {node.value = value; node.dispatchEvent(new Event(event));};
          const cards = () => [...document.querySelectorAll('[data-catalog-chain]')];
          const initial = cards();
          set(search, 'YouTube', 'input');
          const searchRule = cards().length === 1 && cards()[0].dataset.catalogChain === 'youtube';
          set(search, '', 'input');
          const {value, textContent: label} = filter.options[1];
          const assigned = initial.filter(card => card.querySelector('[data-proxy-id="'+CSS.escape(value)+'"]'))
            .map(card=>card.dataset.catalogChain);
          const ids = () => cards().map(card => card.dataset.catalogChain).join();
          set(search, label, 'input');
          const searchProxy = assigned.length > 0 && ids() === assigned.join();
          set(search, '', 'input');
          set(filter, value);
          const filterProxy = ids() === assigned.join();
          set(filter, '');
          const byName = new Intl.Collator(undefined,{numeric:true,sensitivity:'base'});
          const rank = card => card.querySelector('[data-proxy-id] h4 a')?.textContent || '';
          const ruleName = card => card.querySelector('.kedrtm-chain-header h4').textContent;
          const sorted = [...initial].sort((a,b) => Number(!rank(a))-Number(!rank(b)) ||
            byName.compare(rank(a),rank(b)) || byName.compare(ruleName(a),ruleName(b))).map(card=>card.dataset.catalogChain).join();
          set(order, 'proxy');
          const sort = ids() === sorted;
          set(order, 'rule');
          document.querySelector('[data-add-rule]').click();
          const picker = document.querySelector('.modal [data-pick-rule-search]');
          const logos = {};
          for (const [name,key] of [['Apple','apple'], ['Google','google'], ['Oracle','oracle'], ['Amazon / AWS','amazonaws'],
            ['Meduza','meduza'], ['Deezer','deezer']]) {
            set(picker, name, 'input');
            const choices = [...document.querySelectorAll('.modal [data-pick-rule]')];
            const matched = choices.find(choice=>choice.textContent.endsWith('/ '+name));
            const logo = matched?.querySelector('[data-service-logo="'+key+'"]');
            if (logo?.tagName === 'IMG') await logo.decode();
            logos[key] = !!logo && choices.every(choice=>choice.textContent.toLowerCase().includes(name.toLowerCase()));
          }
          [...document.querySelectorAll('.modal button')].find(button=>button.textContent==='Отмена').click();
          return {header,searchRule,searchProxy,filterProxy,sort,pickerAndLogos:Object.values(logos).every(Boolean)};
        })()`);
        if (!Object.values(tools).every(Boolean))
          throw Error('Installed distribution controls or logos failed: ' + JSON.stringify(tools));
        result.distributionTools = tools;
      }
      if (manualDistributionTest) {
        const state = await evaluate(`(() => {
          const board=document.querySelector('.kedrtm-catalog-cards');
          const cards=()=>[...board.querySelectorAll('[data-catalog-chain]')];
          const headings=[...document.querySelectorAll('.kedrtm-section-header')];
          const headers=headings.length===2&&headings.every(header=>getComputedStyle(header).backgroundImage==='none'&&
            getComputedStyle(header).backgroundColor==='rgba(0, 0, 0, 0)');
          const search=document.querySelector('[data-distribution-search]');
          const filter=document.querySelector('[data-distribution-filter]');
          const set=(node,value,type='change')=>{node.value=value;node.dispatchEvent(new Event(type));};
          set(search,'YouTube','input');
          const byName=cards().length===1&&cards()[0].querySelector('h4').textContent==='YouTube';
          set(search,filter.options[1].textContent,'input');
          const ignoresProxy=cards().length===0;
          set(search,'','input');
          const [first,second] = cards();
          const handle=first.querySelector('.kedrtm-drag-rule');
          const transfer=new DataTransfer();
          const box=second.getBoundingClientRect();
          const drag=(node,type)=>node.dispatchEvent(new DragEvent(type,{bubbles:true,cancelable:true,dataTransfer:transfer,
            clientX:Math.floor((box.left+box.right)/2),clientY:Math.floor((box.top+box.bottom)/2)}));
          drag(handle,'dragstart');drag(second,'dragover');
          const movesBeforeDrop=cards()[0]===first&&first.style.order&&second.getAnimations().length>0;
          drag(second,'drop');drag(handle,'dragend');
          const saved=JSON.parse(localStorage.getItem('kedrtm-distribution-order')).filter(id=>cards().some(card=>card.dataset.catalogChain===id));
          const orderSaved=saved[0]===second.dataset.catalogChain;
          const footer=first.querySelector('.kedrtm-chain-footer');
          const switchLeft=first.querySelector('[role=switch]').parentElement.firstChild.textContent==='KillSwitch';
          footer.querySelector('.kedrtm-remove-rule').click();
          const modal=()=>document.querySelector('.modal');
          const button=label=>[...modal().querySelectorAll('button')].find(node=>node.textContent===label);
          const confirmation=modal().textContent.includes('Удалить правило из распределения?')&&!!button('Удалить');
          button('Отмена').click();
          footer.querySelector('.kedrtm-rule-settings').click();
          const devices=modal().querySelector('.kedrtm-device-exceptions');
          const options=!!devices&&!devices.open&&!modal().querySelector('textarea')&&!!modal().querySelector('.kedrtm-force-tcp [role=switch]')&&
            modal().textContent.includes('DNS из настроек KedrTM');
          button('Отмена').click();
          board.querySelector('[data-add-rule]').click();
          const collections=[...modal().querySelectorAll('.kedrtm-rule-collection')];
          const accordion=collections.length>1&&collections.every(node=>!node.open);
          const pick=modal().querySelector('[data-pick-rule-search]');
          set(pick,'Mistral','input');
          const choice=modal().querySelector('[data-pick-rule=catalog_ai_mistral]');
          const ai=!!choice&&choice.textContent==='Mistral AI'&&choice.closest('details').open&&
            ['ИИ','AI'].includes(choice.closest('details').querySelector('summary').textContent)&&!!choice.querySelector('[data-service-logo=mistralai]');
          choice.click();
          const addedLast=cards().at(-1).dataset.catalogChain==='catalog_ai_mistral';
          return {headers,byName,ignoresProxy,movesBeforeDrop,orderSaved,switchLeft,confirmation,options,accordion,ai,addedLast};
        })()`);
        if (!Object.values(state).every(Boolean))
          throw Error('Manual distribution and collections failed: '+JSON.stringify(state));
        result.manualDistribution=state;
      }
      if (draftRemovalTest) {
        result.draftRemoval = await evaluate(`(async () => {
          const requests = [];
          const watch = body => {
            if (typeof body !== 'string' || !/"(job_submit|routing_preview)"/.test(body)) return false;
            requests.push(body);
            return true;
          };
          const send = XMLHttpRequest.prototype.send, fetch = window.fetch;
          XMLHttpRequest.prototype.send = function(body) {
            if (!watch(body)) return send.call(this, body);
          };
          window.fetch = async function(input, init) {
            const body = init?.body ?? (input instanceof Request && input.method === 'POST' ? await input.clone().text() : null);
            if (watch(body)) throw Error('Blocked a write during the staging check');
            return fetch.call(this, input, init);
          };
          try {
            const selected = [...document.querySelectorAll('[data-catalog-chain]')]
              .find(node=>node.querySelector('[data-proxy-id]'));
            const id = selected.dataset.catalogChain;
            const card = () => document.querySelector('[data-catalog-chain="'+CSS.escape(id)+'"]');
            const initial = [...card().querySelectorAll('[data-proxy-id]')].map(node=>node.dataset.proxyId);
            card().querySelector('.kedrtm-remove-rule').click();
            const modal = document.querySelector('.modal');
            [...modal.querySelectorAll('button')].find(node=>node.textContent==='Удалить').click();
            await new Promise(resolve=>setTimeout(resolve,350));
            const staged = !card() && !document.querySelector('[data-save-routes]').disabled &&
              !document.querySelector('[data-reset-routes]').hidden;
            document.querySelector('[data-reset-routes]').click();
            const after = [...card().querySelectorAll('[data-proxy-id]')].map(node=>node.dataset.proxyId);
            return {staged, reset: initial.length > 0 && initial.join() === after.join(), noWriteRequests: requests.length === 0};
          } finally {
            XMLHttpRequest.prototype.send = send;
            window.fetch = fetch;
          }
        })()`);
        if (!Object.values(result.draftRemoval).every(Boolean))
          throw Error('Staging and resetting rule removal failed: ' + JSON.stringify(result.draftRemoval));
      }
      if (headerRouteStatusTest) {
        const message = 'Настройки применены. Проверьте работу приложений.';
        await call('Emulation.setDeviceMetricsOverride', {width:1280,height:900,deviceScaleFactor:1,mobile:false});
        await evaluate(`(async () => {
          const methods = await L.require('routermanager.methods_v54');
          const render = methods.render;
          methods.render = function(data) {
            methods.render = render;
            return render.call(this, {...data, routeNotice:{phase:'applied', text:${JSON.stringify(message)}}});
          };
          const pane = [...document.querySelectorAll('[role=tabpanel]')].find(node=>node.style.display!=='none');
          pane.firstElementChild.refresh();
        })()`);
        await until(`document.querySelector('.kedrtm-tabs .kedrtm-routing-status')?.textContent===${JSON.stringify(message)}`,
          'Routing completion in the tab bar');
        const desktop = await evaluate(`(() => {
          const tabs=document.querySelector('.kedrtm-tab-list').getBoundingClientRect();
          const status=document.querySelector('.kedrtm-routing-status');
          const box=status.getBoundingClientRect();
          const board=document.querySelector('.kedrtm-proxy-strip').getBoundingClientRect();
          return {rightOfTabs:box.left>=tabs.right, aboveCards:box.bottom<=board.top,
            replacesActions:getComputedStyle(document.querySelector('.kedrtm-routing-controls')).display==='none',
            onlyOnce:document.querySelector('.kedrtm').innerText.split(status.textContent).length===2};
        })()`);
        await call('Emulation.setDeviceMetricsOverride', {width:390,height:844,deviceScaleFactor:1,mobile:true});
        const mobile = await evaluate(`(() => {
          const root=document.querySelector('.kedrtm'), status=root.querySelector('.kedrtm-routing-status');
          const fits=status.scrollWidth<=status.clientWidth+1 && root.scrollWidth<=root.clientWidth+1;
          root.querySelector('.kedrtm-routing-dismiss').click();
          return {fits, canDismiss:status.textContent===''};
        })()`);
        result.headerRoutingStatus={...desktop,...mobile};
        if (!Object.values(result.headerRoutingStatus).every(Boolean))
          throw Error('Routing status in the header failed: '+JSON.stringify(result.headerRoutingStatus));
      }
      if (result.tabs.join('|') !== 'Прокси|Правила|Настройки|Журнал' || !result.management || !result.svg ||
          !result.horizontal || !result.dropped || !result.reset || !result.ruleEditor || !result.mobile ||
          !result.compactRules || !result.pickedRule || !result.settings || !result.zapretLogo ||
          (distinctRulesTest && (!result.distinctRules || !result.ruleIcons || !result.sourceSettings || !result.noDuplicatesInPicker)) || errors.length)
        throw Error('Installed proxy and rule view: ' + JSON.stringify({result, errors}));
      fs.writeFileSync(labReport(home?'home-proxy-rule-cards':'lab-proxy-rule-cards'), JSON.stringify(result,null,2)+'\n');
      console.log(JSON.stringify(result)); return;
    }
    const compare = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
    const alphabetical = names => names.every((name, i) => !i || compare.compare(names[i - 1], name) <= 0);
    const setTheme = async dark => {
      await call('Emulation.setEmulatedMedia', {features: [{name: 'prefers-color-scheme', value: dark ? 'dark' : 'light'}]});
      await until(`document.documentElement.dataset.darkmode==='${dark}'`, 'LuCI theme signal');
      return evaluate('getComputedStyle(document.querySelector(".kedrtm")).backgroundColor');
    };
    const light = await setTheme(false), dark = await setTheme(true);
    const result = await evaluate(`(() => {
      const tabs=[...document.querySelectorAll('[role=tab]')].map(node=>node.textContent);
      const root=document.querySelector('.kedrtm');
      const groups=[...root.querySelectorAll('[data-route-catalog]')].map(node=>node.dataset.routeCatalog);
      const method=root.querySelector('[data-method-id] [data-add-catalog]:enabled');
      const directCard=!!root.querySelector('[data-method-id=direct]');
      if (!method) return {tabs,directCard,methods:root.querySelectorAll('[data-method-id]').length};
      const toolbar=root.querySelector('.kedrtm-tabs > .kedrtm-routing-actions');
      const initialHidden=toolbar.hidden;
      const selector='[data-method-id="'+CSS.escape(method.closest('[data-method-id]').dataset.methodId)+'"]';
      method.click();
      const choices=[...document.querySelector('[data-available-catalogs]').options];
      const pickerOnlyUnassigned=choices.length>0 && choices.every(option=>!groups.includes(option.value));
      const pickerNames=choices.map(option=>option.textContent);
      const id=document.querySelector('[data-available-catalogs]').value;
      const pickerColor=getComputedStyle(document.querySelector('[data-available-catalogs]')).backgroundColor;
      [...document.querySelectorAll('.modal button')].find(node=>node.textContent==='Добавить').click();
      const added=root.querySelector(selector+' [data-route-catalog="'+CSS.escape(id)+'"]');
      const reset=toolbar.querySelector('[data-reset-routes]'), apply=toolbar.querySelector('[data-save-routes]');
      const addDraft=!!added && !apply.disabled && !toolbar.hidden && !reset.hidden &&
          ['Применить','Сохранить'].includes(apply.textContent) && reset.textContent==='Сбросить';
      const toolbarRect=toolbar.getBoundingClientRect(), tabRect=root.querySelector('.kedrtm-tab-list').getBoundingClientRect();
      const headerActions=toolbarRect.left>tabRect.right && !root.querySelector('.kedrtm-card-routing button[data-save-routes]');
      reset.click();
      const resetRemoved=!root.querySelector('[data-route-catalog="'+CSS.escape(id)+'"]') && reset.hidden && toolbar.hidden===initialHidden;
      return {tabs, color:getComputedStyle(root).backgroundColor,pickerOnlyUnassigned,
        choiceCount:choices.length, pickerNames, pickerColor,
        addDraft, resetRemoved, directCard, headerActions};
    })()`);
    result.theme = {light, dark};
    result.pickerSorted = result.pickerNames && alphabetical(result.pickerNames);
    delete result.pickerNames;
    const [methodsTab, catalogsTab, settingsTab, journalTab] = result.tabs;
    if (result.tabs.length !== 4 || methodsTab !== 'Прокси' || catalogsTab !== 'Правила' ||
        !['DNS', 'Настройки'].includes(settingsTab) || journalTab !== 'Журнал' || light !== 'rgb(247, 249, 253)' ||
        dark !== 'rgb(25, 25, 25)' || result.directCard ||
        (result.methods !== 0 && (result.pickerColor !== 'rgb(34, 34, 34)' || !result.pickerOnlyUnassigned ||
          !result.pickerSorted || !result.addDraft || !result.resetRemoved || !result.headerActions)))
      throw Error('Installed card view: ' + JSON.stringify(result));
    if (home) {
      const interfaceCard = "[...document.querySelectorAll('[data-method-id]')].find(card=>card.querySelector('.kedrtm-method-dot[data-up=true]')?.title.startsWith('Интерфейс поднят'))";
      if (await evaluate("document.querySelector('.kedrtm').innerText.includes('Методы проксирования')"))
        throw Error('The redundant methods heading is still visible');
      result.methodIcons = await evaluate(`(() => {
        const card=${interfaceCard};
        const actions=[...card.querySelectorAll('.kedrtm-card-actions button')];
        return actions.map(button=>button.dataset.methodAction).join()==='stop-method,edit,remove' &&
            actions.every(button=>button.title===button.getAttribute('aria-label') && button.title &&
              button.textContent.trim()==='' && button.querySelector('svg path') &&
              button.getBoundingClientRect().width===32);
      })()`);
      if (!result.methodIcons) throw Error('Method controls should render accessible icons');
      result.comparisonOutsideEditor = await evaluate(`(async () => {
        if(document.querySelector('[data-method-id] [data-benchmark=open]'))return false;
        const zapret=[...document.querySelectorAll('[data-method-id]')].find(card=>
          card.querySelector('.kedrtm-kind')?.textContent.toLowerCase()==='zapret');
        zapret.querySelector('[data-method-action=edit]').click();
        const dialog=document.querySelector('.modal'), form=dialog.querySelector('.kedrtm-method-editor');
        const scoped=!form.querySelector('[data-benchmark=open]') && !form.querySelector('[data-field=strategy]');
        await new Promise(resolve=>setTimeout(resolve,0));
        dialog.querySelector('.kedrtm-modal-close').click();
        return Boolean(scoped && !document.body.classList.contains('modal-overlay-active'));
      })()`);
      if (!result.comparisonOutsideEditor) throw Error('Zapret comparison belongs to the rule card');
      result.cardLayout = await evaluate(`(() => {
        const card=${interfaceCard};
        const heading=card.querySelector('.kedrtm-method-heading'), name=heading.querySelector('h4');
        const header=card.querySelector('.kedrtm-method-top'), dot=name.querySelector('.kedrtm-method-dot');
        const kind=header.querySelector('.kedrtm-kind').getBoundingClientRect(), top=header.getBoundingClientRect();
        const headerAligned=Math.abs(kind.top-top.top)<2 && Math.abs(kind.right-top.right)<2 &&
          name.getBoundingClientRect().right<=kind.left && !header.querySelector('.kedrtm-card-actions');
        const status=dot?.dataset.up==='true' && dot.getAttribute('aria-label').startsWith('Интерфейс поднят') &&
          !card.innerText.includes('Интерфейс поднят');
        const listPosition=[...document.querySelectorAll('.kedrtm-card-catalogs')].every(catalogs => {
          const gap=catalogs.getBoundingClientRect().top-catalogs.previousElementSibling.getBoundingClientRect().bottom;
          return gap>=0 && gap<=16 && getComputedStyle(catalogs).borderTopWidth==='0px';
        });
        const bottomButtons=[...document.querySelectorAll('[data-method-id]')].every(method=>{
          const footer=method.querySelector('.kedrtm-card-footer');
          const button=footer.querySelector('[data-add-catalog]'), style=getComputedStyle(method);
          const expected=method.getBoundingClientRect().bottom-parseFloat(style.paddingBottom)-parseFloat(style.borderBottomWidth);
          const toolbar=footer.querySelector('.kedrtm-card-actions').getBoundingClientRect(), add=button.getBoundingClientRect();
          return Math.abs(add.bottom+parseFloat(getComputedStyle(button).marginBottom)-expected)<2 &&
              Math.abs(toolbar.bottom-expected)<2 && Math.abs(toolbar.right-footer.getBoundingClientRect().right)<2 &&
              toolbar.left>=add.right;
        });
        card.querySelector('[data-method-action=edit]').click();
        const modal=document.querySelector('.modal');
        const iface=modal.querySelector('[data-method-interface]')?.textContent;
        const inEditor=!!iface && !card.querySelector('.kedrtm-resource');
        [...modal.querySelectorAll('button')].find(button=>button.textContent==='Отмена').click();
        return {headerAligned,status,listPosition,bottomButtons,inEditor};
      })()`);
      if (!Object.values(result.cardLayout).every(Boolean)) throw Error('Method card layout: '+JSON.stringify(result.cardLayout));
      result.minimumCardHeight = await evaluate(`[...document.querySelectorAll('.kedrtm-method-card')].every(card=>
        getComputedStyle(card).minHeight==='300px' && card.getBoundingClientRect().height>=300)`);
      if (!result.minimumCardHeight) throw Error('Method cards should have a minimum height of 300 px');
      result.statusDots = await evaluate(`(() => {
        const cards=[...document.querySelectorAll('.kedrtm-method-card')];
        const positioned=cards.every(card=>{
          const dot=card.querySelector('h4').firstElementChild;
          return dot.matches('.kedrtm-method-dot') && dot.title===dot.getAttribute('aria-label') &&
              dot.getBoundingClientRect().right<dot.nextElementSibling.getBoundingClientRect().left;
        });
        const running=cards.filter(card=>card.querySelector('.kedrtm-method-dot[data-up=true]')?.title==='Процесс запущен');
        return positioned && running.length>0 && running.every(card=>!card.innerText.includes('Процесс запущен'));
      })()`);
      if (!result.statusDots) throw Error('All methods must show a status dot to the left of the name');
      result.telegramCards = await evaluate(`(() => {
        const active=[...document.querySelectorAll('[data-route-catalog=telegram]')];
        return active.length===2 && !document.querySelector('[data-route-catalog=telegram_capture_extra]') &&
            ['TCP','UDP'].every(network=>active.some(row=>row.querySelector('small')?.textContent===network));
      })()`);
      if (!result.telegramCards) throw Error('Telegram sources should share a card within each assigned method');
      result.catalogListScroll = await evaluate(`(() => {
        const list=document.querySelector('.kedrtm-card-catalogs ul');
        const add=list.parentElement.querySelector('[data-add-catalog]');
        const rows=Array.from({length:20},()=>list.firstElementChild.cloneNode(true));
        list.append(...rows);
        try {
          list.scrollTop=list.scrollHeight;
          return getComputedStyle(list).overflowY==='auto' && list.scrollTop>0 &&
            list.clientHeight<=240 && add.getBoundingClientRect().top>=list.getBoundingClientRect().bottom;
        } finally {
          rows.forEach(row=>row.remove());
          list.scrollTop=0;
        }
      })()`);
      if (!result.catalogListScroll) throw Error('The method card does not constrain catalog list scrolling');
      const power = 'document.querySelector(".kedrtm-header button[role=switch]")';
      await until(`${power}?.getAttribute('aria-checked')==='true' && !${power}.disabled`, 'Enabled header switch');
      result.compactPowerSwitch = await evaluate(`(() => {
        const button=${power}, track=button.querySelector('.kedrtm-power-track');
        return button.textContent.trim()==='' && track.getBoundingClientRect().width<=36 &&
            button.getBoundingClientRect().width>=44;
      })()`);
      if (!result.compactPowerSwitch) throw Error('Header switch is not compact or lacks its click target');
      result.stopConfirmation = await evaluate(`(async () => {
        (${power}).click();
        const modal=document.querySelector('.modal');
        const explainsDirect=modal?.textContent.includes('Трафик всех правил пойдёт напрямую');
        await new Promise(resolve=>setTimeout(resolve,0));
        const cross=modal.querySelector('.kedrtm-modal-close');
        const title=modal.querySelector('h4').getBoundingClientRect(), position=cross.getBoundingClientRect();
        const topRight=Math.abs(title.top-position.top)<2 && Math.abs(title.right-position.right)<2;
        cross.click();
        return explainsDirect && topRight && !document.body.classList.contains('modal-overlay-active') &&
            document.querySelector('.kedrtm-header [role=switch]').getAttribute('aria-checked')==='true';
      })()`);
      if (!result.stopConfirmation) throw Error('The power switch must use the global direct-routing confirmation');
      result.dragAndDrop = await evaluate(`(() => {
        const source=document.querySelector('[data-route-catalog=youtube]');
        const from=source.closest('[data-method-id]');
        const target=[...document.querySelectorAll('[data-method-id]')].find(card=>card!==from);
        const dataTransfer=new DataTransfer();
        source.dispatchEvent(new DragEvent('dragstart',{bubbles:true,dataTransfer}));
        target.dispatchEvent(new DragEvent('dragover',{bubbles:true,cancelable:true,dataTransfer}));
        const highlighted=target.classList.contains('kedrtm-drop-target');
        target.dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer}));
        const moved=!!document.querySelector('[data-method-id="'+target.dataset.methodId+'"] [data-route-catalog=youtube]');
        document.querySelector('[data-reset-routes]').click();
        return source.draggable&&highlighted&&moved&&!document.querySelector('.kedrtm-conflicts');
      })()`);
      if (!result.dragAndDrop) throw Error('Dragging a catalog between installed methods failed');
      result.directPicker = await evaluate(`(() => {
        document.querySelector('[data-route-catalog=youtube] [data-remove-catalog]').click();
        const hidden=!document.querySelector('[data-route-catalog=youtube]');
        document.querySelector('[data-method-id] [data-add-catalog]:enabled').click();
        const selectable=[...document.querySelector('[data-available-catalogs]').options].some(option=>option.value==='youtube');
        [...document.querySelectorAll('.modal button')].find(node=>node.textContent==='Отмена').click();
        const save=document.querySelector('[data-save-routes]');
        const available=save && !save.disabled && save.textContent==='Применить' &&
            document.querySelectorAll('[data-save-routes]').length===1;
        document.querySelector('[data-reset-routes]').click();
        return hidden&&selectable&&available;
      })()`);
      if (!result.directPicker) throw Error('DIRECT draft, reassignment, or the unified route action is missing');
      result.youtubeSettings = await evaluate(`(() => {
        document.querySelector('[data-route-catalog=youtube] [data-catalog-settings]').click();
        const modal=document.querySelector('.modal');
        const shared=!!modal.querySelector('.kedrtm-rule-options .kedrtm-route-fields') && !modal.textContent.includes('Способ обхода');
        [...modal.querySelectorAll('button')].find(node=>node.textContent==='Отмена').click();
        return shared;
      })()`);
      if (!result.youtubeSettings) throw Error('YouTube settings are missing or still control the method');
    }
    await evaluate("[...document.querySelectorAll('[role=tab]')].find(node=>node.textContent==='Правила').click()");
    const catalogReady = "!!document.querySelector('[data-rule-pick]') || !!document.querySelector('.kedrtm-catalog-own select')?.options.length";
    const catalogFailure = "[role=tabpanel]:not([style*='display: none']) > .alert-message.error";
    await until(`${catalogReady} || !!document.querySelector(${JSON.stringify(catalogFailure)})`, 'Catalog names');
    if (!await evaluate(catalogReady))
      throw Error(await evaluate(`document.querySelector(${JSON.stringify(catalogFailure)})?.textContent`));
    const sidebar = await evaluate("!!document.querySelector('[data-rule-pick]')");
    const catalogNames = () => evaluate(sidebar ?
      "[...document.querySelectorAll('[data-rule-pick] strong')].map(node=>node.textContent)" :
      "[...document.querySelector('.kedrtm-catalog-own select').options].map(option=>option.textContent)");
    const ascending = await catalogNames();
    await evaluate("document.querySelector('.kedrtm-catalog-own [aria-label=\"Сортировка по названию\"]').click()");
    const descending = await catalogNames();
    result.catalogNameAudit = {count: ascending.length, unique: sidebar ? await evaluate(`(()=>{
      const ids=[...document.querySelectorAll('[data-rule-pick]')].map(node=>node.dataset.rulePick);
      return new Set(ids).size===ids.length;
    })()`) : new Set(ascending).size === ascending.length,
      format: ascending.every(name => sidebar ? name.trim() : /^\S.* \/ \S/.test(name)), sorted: alphabetical(ascending),
      reversed: JSON.stringify(descending) === JSON.stringify(ascending.toReversed())};
    if (!Object.values(result.catalogNameAudit).every(Boolean))
      throw Error('Catalog names or sorting failed: ' + JSON.stringify(result.catalogNameAudit));
    if (home) {
      result.telegramSources = await evaluate(`(() => {
        const rule=document.querySelector('[data-rule-pick=telegram]');
        if(rule)rule.click();
        else {
          const group=document.querySelector('.kedrtm-catalog-own select[data-edit]');
          group.value='telegram';
          group.dispatchEvent(new Event('change'));
        }
        const sources=document.querySelector('[data-catalog-source]');
        return !sources.hidden && [...sources.options].map(option=>option.value).sort().join()===
            'telegram,telegram_capture_extra';
      })()`);
      if (!result.telegramSources || ascending.includes('Messaging / Telegram capture'))
        throw Error('Telegram capture should appear only as a source of Telegram');
      await until(`!![...document.querySelectorAll('.kedrtm-catalog-own button')].find(node=>
        node.textContent==='Объединить дубликаты'&&!node.disabled)`, 'Available catalog actions');
      await evaluate("[...document.querySelectorAll('.kedrtm-catalog-own button')].find(node=>node.textContent==='Объединить дубликаты').click()");
      await until("document.querySelector('.modal h4')?.textContent==='Объединение правил'", 'Duplicate catalog preview');
      result.mergePreviewPreservesYoutube = await evaluate(`(() => {
        const modal=document.querySelector('.modal'), warning=modal.querySelector('section .alert-message.warning');
        const preserves=modal.textContent.includes('Streaming / YouTube') && warning?.textContent.includes('DNS') &&
          ![...modal.querySelectorAll('button')].some(node=>node.textContent==='Объединить');
        [...modal.querySelectorAll('button')].find(node=>node.textContent==='Закрыть').click();
        return preserves;
      })()`);
      if (!result.mergePreviewPreservesYoutube) throw Error('YouTube routing conflicts were missed');
    }
    await evaluate("document.querySelector('[role=tab]').click()");
    await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    if (home) {
      result.longMethodName = await evaluate(`(() => {
        const title=document.querySelector('.kedrtm-method-heading h4');
        const dot=title.querySelector('.kedrtm-method-dot'), name=dot.nextElementSibling;
        const original=name.textContent;
        const style=getComputedStyle(title), lineHeight=parseFloat(style.lineHeight), fontSize=parseFloat(style.fontSize);
        try {
          return ['ExampleProxyWithALongNameWithoutSpacesForWrapping',
            'Длинное название метода обхода для проверки переноса строк'].every(value=>{
            name.textContent=value;
            const range=document.createRange();
            range.selectNodeContents(name);
            const lines=[...range.getClientRects()];
            const dotBox=dot.getBoundingClientRect(), nameBox=name.getBoundingClientRect();
            return lines.length>1 && lineHeight<=fontSize*1.35 &&
                lines.every(line=>Math.abs(line.left-lines[0].left)<1 && line.right<=nameBox.right+1) &&
                Math.abs(lines[1].top-lines[0].top-lineHeight)<1 &&
                Math.abs(dotBox.top+dotBox.height/2-nameBox.top-lineHeight/2)<1 &&
                nameBox.left-dotBox.right>=8;
          });
        } finally { name.textContent=original; }
      })()`);
      if (!result.longMethodName) throw Error('Long method names must wrap compactly and align with the first-line status dot');
      result.mobileFooter = await evaluate(`[...document.querySelectorAll('.kedrtm-card-footer')].every(footer=>{
        const button=footer.querySelector('[data-add-catalog]'), add=button.getBoundingClientRect();
        const icon=button.querySelector('.kedrtm-add-catalog-icon').getBoundingClientRect();
        const controls=footer.querySelector('.kedrtm-card-actions').getBoundingClientRect();
        const centered=icon.width===14 && icon.height===14 &&
            Math.abs(icon.left+icon.right-add.left-add.right)<1 && Math.abs(icon.top+icon.bottom-add.top-add.bottom)<1;
        return centered && button.title==='Добавить правило' && button.getAttribute('aria-label')===button.title &&
            add.width===32 && add.height===32 && controls.left>=add.right &&
            Math.abs(controls.right-footer.getBoundingClientRect().right)<2 &&
            [...footer.querySelectorAll('[data-method-action]')].every(icon=>{
              const box=icon.getBoundingClientRect();
              return box.width===add.width && box.height===add.height && Math.abs(box.top-add.top)<1;
            });
      })`);
      if (!result.mobileFooter) throw Error('Card footer controls must fit beside Add Catalog on narrow screens');
    }
    result.mobile = await evaluate('document.querySelector(".kedrtm").scrollWidth<=document.querySelector(".kedrtm").clientWidth+1');
    if (!result.mobile || errors.length) throw Error('Installed card layout or script failed: ' + JSON.stringify({ result, errors }));
    fs.writeFileSync(labReport(home?'home-method-cards':'lab-method-cards'), JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result)); return;
  }
  const themeTest = process.argv.includes('--theme');
  const activationClean = process.argv.includes('--activation-clean');
  const activationTest = activationClean || process.argv.includes('--activation');
  const orderTest = process.argv.includes('--order');
  const currentTabs = themeTest || activationTest || orderTest || editorTest || powerTest || powerRead;
  await until(currentTabs ? 'document.querySelectorAll(".kedrtm-tab").length===5&&!!document.querySelector(".kedrtm-routing-own")' : '!!document.querySelector(".kedrtm-add-method")', 'Initial page');
  const tabs = await evaluate('[...document.querySelectorAll(".kedrtm-tab")].map(item=>item.textContent)');
  if (currentTabs ? JSON.stringify(tabs)!==JSON.stringify(['Распределение','Прокси','Правила','DNS','Журнал']) : tabs.length !== 4 || tabs[3] !== 'Журнал') throw Error('Unified tab order incorrect');
  const result = { target: base, actual_installed_luci: true, tabs, pages: [], dialogs: [] };
  if (powerRead) {
    const control = 'document.querySelector(".kedrtm-header button[role=switch]")';
    await until(`${control}?.getAttribute('aria-checked')==='true' && !${control}.disabled`, 'Enabled header switch');
    result.power = await evaluate(`(() => {
      const button=${control}, header=button.closest('.kedrtm-header');
      const switchBox=button.getBoundingClientRect(), headerBox=header.getBoundingClientRect();
      const headingBox=header.querySelector('.kedrtm-heading').getBoundingClientRect();
      return {checked:button.getAttribute('aria-checked')==='true',
        topRight:switchBox.left>=headingBox.right && switchBox.right <= headerBox.right &&
          headerBox.right-switchBox.right<36 && switchBox.top-headerBox.top<40,
        css:document.querySelector('link[data-kedrtm-style]')?.href.endsWith('/kedrtm_v8.css')};
    })()`);
    if (!Object.values(result.power).every(Boolean) || errors.length)
      throw Error('Installed power switch layout or runtime check failed: ' + JSON.stringify({power:result.power,errors}));
    fs.writeFileSync(reportFile((home ? 'home' : 'lab') + '-power-header.json'), JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result));return;
  }
  if (powerTest) {
    const control = 'document.querySelector(".kedrtm-header button[role=switch]")';
    const snapshot = () => JSON.parse(remote(fixture('power')));
    const before = snapshot();
    if (before.phase !== 'enabled' || !before.core_running || !before.capture ||
        before.dns_redirect !== !powerClean || !before.lan_dns_udp_tcp)
      throw Error('Lab power fixture is not active');
    await until(`${control}?.getAttribute('aria-checked')==='true'`, 'Enabled header switch');
    await evaluate(`${control}.focus();${control}.click()`);
    await until('!!document.querySelector(".modal .cbi-button-action")', 'Power confirmation');
    if (snapshot().phase !== 'enabled') throw Error('Opening confirmation changed runtime');
    await evaluate('document.querySelector(".modal .cbi-button-action").click()');
    await until(`${control}?.getAttribute('aria-checked')==='false' && !${control}.disabled`, 'Disabled header switch');
    const disabled = snapshot();
    if (disabled.phase !== 'disabled' || disabled.core_running || disabled.capture || disabled.dns_redirect ||
        !disabled.interface_dns ||
        disabled.policy !== before.policy || !disabled.lan_dns_udp_tcp)
      throw Error('Disabled mode did not restore direct network and DNS');
    await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    const mobile = await evaluate(`(() => {
      const header=document.querySelector('.kedrtm-header').getBoundingClientRect(), button=${control}.getBoundingClientRect();
      return button.right <= header.right && button.left >= header.left && button.width > 30;
    })()`);
    if (!mobile) throw Error('Power switch overflows the mobile header');
    await evaluate(`${control}.click()`);
    await until('!!document.querySelector(".modal .cbi-button-action")', 'Enable confirmation');
    await evaluate('document.querySelector(".modal .cbi-button-action").click()');
    await until(`${control}?.getAttribute('aria-checked')==='true' && !${control}.disabled`, 'Re-enabled header switch');
    const after = snapshot();
    if (JSON.stringify(after) !== JSON.stringify(before)) throw Error('The original owned network did not return');
    if (errors.length) throw Error('Power switch runtime errors: ' + JSON.stringify(errors));
    result.power = { before, disabled, after, mobile };
    fs.writeFileSync(labReport('lab-power-ui'), JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result));return;
  }
  if (editorTest) {
    result.editor = await require('./qa-catalog-editor-roundtrip.cjs')({evaluate, until, remote});
    if (errors.length) throw Error('Catalog editor runtime errors: ' + JSON.stringify(errors));
    fs.writeFileSync(reportFile((home ? 'home' : 'lab') + '-catalog-editor-roundtrip.json'), JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result));return;
  }
  if(orderTest){
    const expected=JSON.parse(remote("ubus call luci.kedrtm routing_read '{}'\n")).categories;
    const snapshot=()=>JSON.parse(remote(fixture('catalog-order')));
    const before=snapshot();
    const ids=expected.map(row=>row.id);
    const broad=new Set(['russia_inside','russia_outside','ukraine_inside','geoblock','block']);
    if(!ids.includes('discord')||ids.filter(id=>broad.has(id)).length!==5||!ids.slice(0,5).every(id=>broad.has(id)))throw Error('API broad groups are not first');
    for(let index=1;index<expected.length;index++){
      const previous=expected[index-1],next=expected[index];
      if(previous.scope===next.scope&&(previous.address_stats?.patterns??-1)<(next.address_stats?.patterns??-1))
        throw Error('Larger catalogs do not precede their peers');
    }
    const routing=await evaluate("[...document.querySelectorAll('.kedrtm-routing-table tbody tr')].map(row=>row.querySelector('select[data-catalog]').dataset.catalog)");
    if(JSON.stringify(routing)!==JSON.stringify(ids))throw Error('Routing table reordered catalog metadata');
    await evaluate("document.querySelectorAll('.kedrtm-tab')[2].click()");
    await until("!!document.querySelector('.kedrtm-catalog-own select')?.options.length",'Catalog selector');
    const catalog=await evaluate("[...document.querySelector('.kedrtm-catalog-own select').options].map(option=>option.value)");
    if(JSON.stringify(catalog)!==JSON.stringify(ids))throw Error('Catalog selector reordered catalog metadata');
    await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
    if(await evaluate('document.documentElement.scrollWidth>innerWidth+1'))throw Error('Catalog order mobile overflow');
    const after=snapshot();
    if(JSON.stringify(before)!==JSON.stringify(after))throw Error('Order viewing changed runtime/configuration');
    if(errors.length)throw Error('Order page runtime errors');
    result.order={catalogs:ids.length,first:expected.slice(0,8).map(row=>({id:row.id,scope:row.scope,patterns:row.address_stats?.patterns})),
      both_tabs_match:true,configuration_and_runtime_preserved:true,mobile_overflow:false,errors};
    fs.writeFileSync(reportFile((home?'home':'lab')+'-catalog-order-ui.json'),JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result));return;
  }
  if (activationTest) {
    const snapshot = () => JSON.parse(remote(fixture('activation')));
    const before = snapshot();
    if(!before.activation.eligible || before.core.phase!=='stopped')throw Error('Initial activation requires an inactive disposable fixture');
    if (activationClean && before.policy_initialized) throw Error('Clean activation requires the policy to be absent');
    const button = label => "[...document.querySelectorAll('button')].find(b=>b.textContent==="+JSON.stringify(label)+")";
    await until('!!'+button('Включить KedrTM'), 'First activation entry');
    await evaluate(button('Включить KedrTM')+'.click()');
    await until('!!'+button('Включить'), 'Activation preview modal');
    const previewed = snapshot();
    if (!previewed.policy_initialized || (activationClean && previewed.catalogs !== 176) ||
        previewed.core.phase !== 'stopped' || previewed.core.capture_applied ||
        previewed.operations !== before.operations || previewed.dhcp_sha256 !== before.dhcp_sha256)
      throw Error('Policy initialization changed live routing or failed to seed defaults');
    await evaluate(button('Включить')+'.click()');
    await until('!!'+button('Интернет работает'), 'LAN confirmation', 180000);
    const waiting=snapshot();
    if(waiting.activation.phase!=='awaiting_confirmation'||waiting.operations!==before.operations+1)throw Error('Activation was not a single live operation');
    await call('Page.reload',{ignoreCache:true});
    await until('!!'+button('Интернет работает'), 'Confirmation after page reload', 45000);
    const reloaded=snapshot();
    if(reloaded.activation.operation!==waiting.activation.operation||reloaded.operations!==waiting.operations)throw Error('Page reload submitted another operation');
    await call('Emulation.setDeviceMetricsOverride', {width:390,height:844,deviceScaleFactor:1,mobile:true});
    const overflow=await evaluate('document.documentElement.scrollWidth>innerWidth+1');
    if(overflow)throw Error('Activation controls overflow on mobile');
    await evaluate(button('Интернет работает')+'.click()');
    for(let attempt=0;attempt<40;attempt++){
      const value=snapshot();
      if(value.activation.phase==='committed'&&!value.activation.running)break;
      await wait(500);
    }
    const after=snapshot();
    if(after.activation.phase!=='committed'||after.core.phase!=='active'||!after.core.api_ready||
       !after.core.capture_applied||!after.core.desired_policy_matches)throw Error('Initial activation did not commit');
    if(errors.length)throw Error('Activation page runtime errors: '+JSON.stringify(errors));
    result.activation={installed_rpc_and_system_driver:true,explicit_confirmation:true,page_reload_same_operation:true,
      before,previewed,waiting,reloaded,after,mobile_overflow:overflow,runtime_errors:errors,home_router_changed:false};
    fs.writeFileSync(labReport('lab-first-activation-ui'),JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result));
    return;
  }
  if (themeTest) {
    const selectTab = async index => {
      await evaluate(`document.querySelectorAll('.kedrtm-tab')[${index}].click()`);
      await until(`!!document.querySelectorAll('.kedrtm-pane')[${index}].querySelector('h1,h2')`, 'Tab ' + index);
    };
    const screenshot = async name => {
      const value = await call('Page.captureScreenshot', { format: 'png' });
      fs.writeFileSync(reportFile((home?'home-':'') + name + '.png'), Buffer.from(value.data, 'base64'));
    };
    const paint = async (selector, dark, accent=false) => {
      const value = await evaluate(`(()=>{const n=document.querySelector(${JSON.stringify(selector)}),s=getComputedStyle(n);return {background:s.backgroundColor,color:s.color,scheme:s.colorScheme}})()`);
      const luminance = css => {
        const rgb = css.match(/[\d.]+/g).slice(0,3).map(Number).map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4;});
        return rgb[0]*.2126+rgb[1]*.7152+rgb[2]*.0722;
      };
      const bg=luminance(value.background),fg=luminance(value.color),contrast=(Math.max(bg,fg)+.05)/(Math.min(bg,fg)+.05);
      if ((!accent&&(dark ? bg>.2 : bg<.8)) || contrast<4.5 || !value.scheme.includes(dark?'dark':'light'))
        throw Error('Control theme/contrast failed: '+JSON.stringify({...value,contrast,dark}));
      return {...value,contrast:Math.round(contrast*100)/100};
    };
    await selectTab(0);
    result.simple_distribution = await evaluate("(()=>{const r=document.querySelector('.kedrtm-routing-own');return {basic:r.querySelectorAll('[data-protocol=both]').length,advanced:r.querySelectorAll('[data-protocol=tcp],[data-protocol=udp]').length,checked:r.querySelector('[data-routing-advanced]').checked}})()");
    if(!result.simple_distribution.basic||result.simple_distribution.advanced||result.simple_distribution.checked)
      throw Error('Distribution is not simple by default');
    await evaluate("(()=>{const t=document.querySelector('[data-routing-advanced]');t.checked=true;t.dispatchEvent(new Event('change'))})()");
    result.advanced_distribution = await evaluate("document.querySelectorAll('.kedrtm-routing-own [data-protocol=tcp],.kedrtm-routing-own [data-protocol=udp]').length");
    if(result.advanced_distribution!==result.simple_distribution.basic*2)throw Error('Advanced protocol controls missing');
    await evaluate("(()=>{const t=document.querySelector('[data-routing-advanced]');t.checked=false;t.dispatchEvent(new Event('change'))})()");
    await selectTab(3);
    await until("!!document.querySelector('.kedrtm-dns-settings [data-dns-role=upstream] input')", 'Inline DNS form');
    result.inline_dns = await evaluate("!!document.querySelector('.kedrtm-dns-settings')&&!document.querySelector('[data-kedrtm=dns]')");
    await selectTab(4);
    await until('!!document.querySelector(".router-panel #connection_state")', 'Journal controls');
    result.state_options = await evaluate("[...document.querySelector('.router-panel #connection_state').options].map(o=>({value:o.value,text:o.textContent}))");
    if (await evaluate("!!document.querySelector('.router-panel #scope')") ||
        JSON.stringify(result.state_options.map(o=>o.text))!==JSON.stringify(['Все состояния','Активно','Завершено','Ошибки']) ||
        JSON.stringify(result.state_options.map(o=>o.value))!==JSON.stringify(['','active','closed','failed']))
      throw Error('Duplicate scope or split error filters remain');
    await evaluate("(()=>{const s=document.querySelector('.router-panel #connection_state');s.value='failed';s.dispatchEvent(new Event('change',{bubbles:true}))})()");
    if(await evaluate("!!document.querySelector('.router-panel #failure-help')"))throw Error('Redundant error explanation');
    result.theme = {};
    for (const dark of [false,true]) {
      await call('Emulation.setEmulatedMedia', {features:[{name:'prefers-color-scheme',value:dark?'dark':'light'}]});
      await until(`document.documentElement.getAttribute('data-darkmode')==='${dark}'`, 'LuCI theme signal');
      result.theme[dark?'dark':'light'] = await paint('.router-panel #connection_state',dark);
      result.theme[(dark?'dark':'light')+'_export'] = await paint('.router-panel #export',dark,true);
      if(!await evaluate("(()=>{const p=document.querySelector('.kedrtm'),r=document.createElement('span');r.style.background='var(--k-blue)';p.appendChild(r);const expected=getComputedStyle(r).backgroundColor;r.remove();return getComputedStyle(document.querySelector('.router-panel #export')).backgroundColor===expected})()"))
        throw Error('CSV button does not use the theme accent');
      await screenshot('theme-'+(dark?'dark':'light')+'-journal');
    }
    // LuCI's explicit light selection must override a dark OS preference.
    await evaluate("document.documentElement.setAttribute('data-darkmode','false')");
    result.forced_luci_light_over_dark_os = await paint('.router-panel #connection_state',false);
    await evaluate("document.documentElement.setAttribute('data-darkmode','true')");
    await selectTab(1);
    await until('!!document.querySelector(".kedrtm-add-method")', 'Methods');
    await evaluate("document.querySelector('.kedrtm-add-method').click()");
    await until('!!document.querySelector(".kedrtm-method-editor")', 'Method modal');
    result.dark_modal = await paint('.kedrtm-method-editor input[data-field=label]',true);
    await screenshot('theme-dark-method-modal');
    await evaluate("[...document.querySelectorAll('.kedrtm-method-editor button')].find(b=>b.textContent==='Отмена').click()");
    await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
    result.mobile = [];
    for (let index=0;index<5;index++) {
      await selectTab(index);
      await wait(200);
      const overflow=await evaluate('document.body.scrollWidth>innerWidth+1');
      result.mobile.push({tab:tabs[index],overflow});
      if(overflow)throw Error('Mobile overflow: '+tabs[index]);
      if(index===3)await screenshot('theme-dark-mobile-dns');
      if(index===4)await screenshot('theme-dark-mobile-journal');
    }
    result.runtime_errors=errors;
    if(errors.length)throw Error('UI runtime errors: '+JSON.stringify(errors));
    fs.writeFileSync(reportFile((home?'home':'lab')+'-theme-ui.json'),JSON.stringify(result,null,2)+'\n');
    console.log(JSON.stringify(result));
    return;
  }
  if (process.argv.includes('--first-use')) {
    const snapshot = () => JSON.parse(remote(fixture('first-use')));
    const before = snapshot();
    if (before.initialized || before.capture_present) throw Error('First-use fixture must have no policy/capture');
    await evaluate("document.querySelector('.kedrtm-add-method').click()");
    await until('!!document.querySelector(".kedrtm-method-editor")', 'First method editor');
    await evaluate(`(()=>{const p=document.querySelector('.kedrtm-method-editor');const k=p.querySelector('[data-field=kind]');k.value='zapret';k.dispatchEvent(new Event('change',{bubbles:true}));p.querySelector('[data-field=label]').value='QA First use';p.querySelector('[data-save-method]').click()})()`);
    await until("[...document.querySelectorAll('.kedrtm-method-card h4')].some(h=>h.textContent==='QA First use')", 'First method saved');
    const after = snapshot();
    if (!after.initialized || after.methods !== 1 || after.catalogs !== 176 || after.assignments ||
        after.enabled_methods || after.capture_present || after.core !== 'stopped' ||
        before.dns_sha256 !== after.dns_sha256 || before.routes_sha256 !== after.routes_sha256)
      throw Error('First save changed live routing or failed inventory initialization');
    await evaluate('document.querySelectorAll(".kedrtm-tab")[1].click()');
    await until('document.querySelectorAll(".kedrtm-routing-own tbody tr").length===176', 'Initial distribution');
    const activation = await evaluate("[...document.querySelectorAll('button')].filter(b=>/Включить маршрутизацию|Запустить маршрутизацию|Активировать KedrTM/.test(b.textContent)).length>0");
    await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    const overflow = await evaluate('document.body.scrollWidth>innerWidth+1');
    result.first_use = { empty_policy_before: true, first_method_created_in_ui: true, initial_catalogs: after.catalogs,
      method_not_started_implicitly: true, dns_routes_capture_preserved: true, initial_routing_activation_ui: activation,
      mobile_overflow: overflow, errors, production_changed: false };
    fs.writeFileSync(reportFile('lab-first-use-ui.json'), JSON.stringify(result, null, 2) + '\n');
    if (overflow || errors.length) throw Error('First-use UI failed layout/runtime checks');
    console.log(JSON.stringify(result));
    return;
  }
  if (process.argv.includes('--warp-errors')) {
    const cases = [['head_403', 'HTTP 403'], ['head_429', 'HTTP 429'], ['head_unreachable', 'API регистрации WARP недоступен'],
      ['dns', 'разрешить имя'], ['timeout_output', 'Таймаут регистрации'], ['timeout', 'Таймаут регистрации'],
      ['eof', 'закрыто до ответа'], ['denied', 'отклонил регистрацию'], ['rate', 'частоту регистрации'],
      ['failed', 'Проверьте путь регистрации'], ['invalid_result', 'регистрация WARP повреждена'],
      ['license_401', 'отклонил ключ'], ['license_403', 'отклонил ключ'], ['license_429', 'частоту обновления'],
      ['license_500', 'Не удалось обновить ключ'], ['license_unreachable', 'API обновления ключа WARP недоступен'], ['clear_403', 'отклонил ключ'],
      ['outcome_unknown', 'Исход регистрации неизвестен']];
    const visible = await evaluate(`(()=>{const expected=${JSON.stringify(cases)};return expected.map(([name,text])=>{const card=[...document.querySelectorAll('.kedrtm-method-card')].find(item=>item.querySelector('h4')?.textContent==='QA WARP '+name);return {case:name,visible:!!card?.querySelector('.kedrtm-method-state')?.textContent.includes(text)}})})()`);
    if (visible.some(item => !item.visible)) throw Error('WARP error feedback missing: ' + JSON.stringify(visible));
    if (await evaluate(`document.documentElement.outerHTML.includes('fixture-provider-secret-never-public')||document.documentElement.outerHTML.includes('PRIVATE1-LICENSE2-VALUE003')`))
      throw Error('WARP provider fixture escaped into the DOM');
    await evaluate("document.querySelector('.kedrtm-add-method').click()");
    await until('!!document.querySelector(".kedrtm-method-editor")', 'WARP editor');
    await evaluate(`(()=>{const p=document.querySelector('.kedrtm-method-editor');const k=p.querySelector('[data-field=kind]');k.value='warp';k.dispatchEvent(new Event('change',{bubbles:true}));p.querySelector('[data-field=label]').value='Invalid key QA';p.querySelector('[data-field=license]').value='not-a-valid-key';p.querySelector('[data-save-method]').click()})()`);
    await until("document.querySelector('.kedrtm-method-editor')?.innerText.includes('три группы по 8')", 'Early key validation');
    const invalidRejected = await evaluate("document.body.classList.contains('modal-overlay-active') && !document.querySelector('[data-save-method]').disabled");
    if (!invalidRejected) throw Error('Invalid WARP key must leave the editor open for correction');
    await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    const overflow = await evaluate('document.body.scrollWidth>innerWidth+1');
    result.warp_errors = { cases: visible, invalid_key_rejected_before_save: invalidRejected, provider_secrets_absent: true,
      mobile_overflow: overflow, errors, controlled_provider_responses: true, paid_activation_verified: false };
    fs.writeFileSync(reportFile('lab-warp-error-ui.json'), JSON.stringify(result, null, 2) + '\n');
    const screenshot = await call('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(reportFile('lab-warp-error-mobile.png'), Buffer.from(screenshot.data, 'base64'));
    if (overflow || errors.length) throw Error('WARP error UI failed layout/runtime checks');
    console.log(JSON.stringify(result));
    return;
  }
  if (process.argv.includes('--benchmark')) {
    const snapshot = () => {
      const {categories, methods, revision} = JSON.parse(remote("ubus call luci.kedrtm routing_read '{}'\n"));
      const {runtime} = JSON.parse(remote("ubus call luci.kedrtm read '{}'\n"));
      const rule = categories.find(item => item.id === 'benchmark_fixture');
      const method = methods.find(item => item.kind === 'zapret' &&
        (rule.tcp.failover ?? [rule.tcp.method]).includes(item.id));
      const others = Object.fromEntries(categories.filter(item => item.id !== rule.id)
        .map(item => [item.id, item.tcp.zapret_strategies || {}]));
      return {id: method.id, fallback: method.strategy, strategy: rule.tcp.zapret_strategies?.[method.id],
        methodPid: runtime[method.id]?.pid, revision, others};
    };
    const before = snapshot();
    const tile = `[data-catalog-chain="benchmark_fixture"] [data-proxy-id="${before.id}"]`;
    const entry = JSON.stringify(tile + ' [data-benchmark=open]:enabled');
    await until(`!!document.querySelector(${entry})`, 'Benchmark action in the rule');
    await evaluate(`document.querySelector(${entry}).click()`);
    await until('document.querySelector("[data-benchmark=start]")?.disabled===false', 'Benchmark plan');
    const targetCount = await evaluate(`(() => {
      const panel = document.querySelector('[data-rule-benchmark=benchmark_fixture]');
      const mode = panel?.querySelector('[data-benchmark=mode]');
      if (!mode || panel.querySelector('select:not([data-benchmark=mode])')) throw Error('The active rule must already be selected');
      mode.value = 'full';
      mode.dispatchEvent(new Event('change', { bubbles: true }));
      const count = document.querySelector('[data-benchmark=count]');
      if (count.min !== '1' || !(+count.max >= 1)) throw Error('Wrong address count limits');
      count.value = count.max;
      count.dispatchEvent(new Event('input', { bubbles: true }));
      return +count.value;
    })()`);
    await until('document.querySelector("[data-benchmark=start]")?.disabled===false', 'Maximum-size benchmark plan');
    await evaluate('document.querySelector("[data-benchmark=start]").click()');
    await until(`document.querySelectorAll('.kedrtm-benchmark-score').length === 71 &&
      !document.querySelector('[data-benchmark=cancel]:not([hidden])')`, 'Full native benchmark result', 240000);
    const scores = await evaluate(`[...document.querySelectorAll('.kedrtm-benchmark-score')]
      .map(score => score.textContent.split('/').map(Number))`);
    if (scores.length !== 71 || scores.some(([success, total], i) =>
        !Number.isInteger(success) || total !== targetCount || i > 0 && success > scores[i - 1][0]))
      throw Error('Unexpected benchmark scores: ' + JSON.stringify(scores));
    const combined = await evaluate(`[...document.querySelectorAll('[data-benchmark-result^=fake-] .kedrtm-benchmark-parameters')]
      .filter(code => code.textContent.split('\\n').length === 2).length`);
    if (combined !== 50) throw Error('Expected 50 profiles with two TLS actions');
    const measured = snapshot();
    if (JSON.stringify(measured) !== JSON.stringify(before))
      throw Error('Benchmark unexpectedly changed routing or desired settings');
    await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    const overflow = await evaluate('document.body.scrollWidth>innerWidth+1');
    const screenshot = await call('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(reportFile('lab-benchmark-mobile.png'), Buffer.from(screenshot.data, 'base64'));
    if (overflow) throw Error('Benchmark modal overflows mobile viewport');
    const selected = await evaluate(`(() => {
      const choice = document.querySelector('[data-benchmark-strategy]:enabled');
      if (!choice) throw Error('No usable strategy measurement');
      choice.click();
      return choice.dataset.benchmarkStrategy;
    })()`);
    await until('!!document.querySelector("[data-save-routes]:enabled")', 'Rule draft ready');
    await evaluate('document.querySelector("[data-save-routes]:enabled").click()');
    let after;
    for (let attempt = 0; attempt < 25; attempt++) {
      after = snapshot();
      if (after.strategy === selected) break;
      await wait(500);
    }
    result.benchmark = { scoped_rule: true, native_results: true, selected, scores, before, measured, after, mobile_overflow: overflow, errors };
    fs.writeFileSync(reportFile('lab-benchmark-ui.json'), JSON.stringify(result, null, 2) + '\n');
    if (after.strategy !== selected || after.methodPid !== before.methodPid || after.fallback !== before.fallback ||
        JSON.stringify(after.others) !== JSON.stringify(before.others))
      throw Error('Strategy application was not isolated to the selected rule');
    console.log(JSON.stringify(result));
    return;
  }
  for (let index = 0; index < 4; index++) {
    await evaluate(`document.querySelectorAll('.kedrtm-tab')[${index}].click()`);
    await until(`(()=>{const p=document.querySelectorAll('[role=tabpanel]')[${index}];return p&&p.innerText.length>30&&!p.innerText.includes('Загрузка…')})()`, 'Tab ' + index);
    await wait(1200);
    result.pages.push(await evaluate(`(()=>{const p=document.querySelectorAll('[role=tabpanel]')[${index}];return {index:${index},chars:p.innerText.length,rows:p.querySelectorAll('tbody tr').length,selectors:p.querySelectorAll('select[data-catalog]').length,catalog_choices:p.querySelector('.kedrtm-catalog-own select')?.options.length||0,errors:[...p.querySelectorAll('.alert-message.error')].map(e=>e.innerText)}})()`));
    if (index === 1 && (result.pages.at(-1).rows < 176 || result.pages.at(-1).selectors < 352))
      throw Error('Packaged catalog selectors are missing');
  }
  await evaluate("document.querySelector('.kedrtm-tab').click(); document.querySelector('.kedrtm-add-method').click()");
  await until('!!document.querySelector(".kedrtm-method-editor")', 'Method editor');
  for (const kind of ['amnezia', 'warp', 'zapret', 'telegram_ws']) {
    await evaluate(`(()=>{const s=document.querySelector('.kedrtm-method-editor select');s.value=${JSON.stringify(kind)};s.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    result.dialogs.push(await evaluate(`(()=>{const p=document.querySelector('.kedrtm-method-editor');return {kind:${JSON.stringify(kind)},inputs:p.querySelectorAll('input,select,textarea').length,labels:[...p.querySelectorAll('label')].map(e=>e.innerText)}})()`));
    if (result.dialogs.at(-1).inputs < 4) throw Error('Incomplete method form: ' + kind);
  }
  await call('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  result.mobile_overflow = await evaluate('document.body.scrollWidth>innerWidth+1');
  const screenshot = await call('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(reportFile('lab-ui-mobile.png'), Buffer.from(screenshot.data, 'base64'));
  result.runtime_errors = errors;
  const report = reportFile('lab-ui.json');
  fs.writeFileSync(report, JSON.stringify(result, null, 2) + '\n');
  if (errors.length || result.pages.some(page => page.errors.length) || result.mobile_overflow) throw Error(`Installed LuCI acceptance failed; inspect ${report}`);
  console.log(JSON.stringify(result));
})().catch(error => { console.error(error.message); process.exitCode = 1; }).finally(() => {
  if (session) { try { remote(`ubus call session destroy '${JSON.stringify({ ubus_rpc_session: session })}' >/dev/null\n`); } catch {} }
  if (ws) ws.close();
  browser.kill();
  if (proxy) { proxy.closeAllConnections(); proxy.close(); }
  if (bridgeReplies) bridgeReplies.close();
  if (bridge) { bridge.stdin.end(); bridge.kill(); }
});
