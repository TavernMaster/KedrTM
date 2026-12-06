module.exports = async function checkMethodRedraw({evaluate, until, setFixture}) {
  const started = 'qa_runtime_started';
  const subscription = 'qa_runtime_subscription';
  const servers = Array.from({length:256}, (_, i) => ({
    id:'s'+i, label:'Server '+i, enabled:true, server:'127.0.0.1', port:4800+i, transport:'tcp'
  }));
  const methods = [{id:started, label:'Start fixture', kind:'warp', managed:true, enabled:true},
    {id:subscription, label:'Subscription fixture', kind:'vless_subscription', enabled:true, subscription:{servers}}];
  for (let i = 0; i < 48; i++)
    methods.push({id:'qa_runtime_'+i, label:'Proxy '+i, kind:'warp', managed:true, enabled:true});
  const runtime = Object.fromEntries(methods.map(method => [method.id, {phase:'stopped', running:false}]));
  const policy = {methods, revision:'qa-runtime', runtime};
  const route = {explicit:true, method:subscription, failover:[subscription]};
  let actions = 0, reads = 0;
  setFixture((method, params) => {
    if (method === 'method_action' && params?.id === started && params.action === 'start') {
      actions++;
      return {id:started,phase:'queued',job_running:true};
    }
    if (method === 'read' && actions) {
      reads++;
      return {...policy, runtime:{...runtime,[started]:{running:true,phase:'running',job_running:false}}};
    }
  });
  try {
    await evaluate(`(async () => {
      const path = performance.getEntriesByType('resource').map(e => e.name)
        .find(name => /\\/routermanager\\/methods_v\\d+\\.js(?:\\?|$)/.test(name));
      const page = await L.require('routermanager.' + path.match(/(methods_v\\d+)\\.js/)[1]);
      const data = ${JSON.stringify({policy,routing:{methods,categories:[
        {id:'qa_runtime_rule', tcp:route, udp:route}
      ]}})};
      const root = page.render(data);
      root.classList.add('kedrtm');
      document.body.append(root);
      const selector = '[data-method-id=${started}]';
      const lists = [...root.querySelectorAll('details[data-subscription=${subscription}]')];
      lists.forEach(list => list.open = true);
      window.qaMethodRedraw = {root, lists, selector, previous:root.querySelector(selector),
        siblings:[...root.querySelectorAll('[data-method-id]')].filter(card => !card.matches(selector))};
    })()`);
    await until(`qaMethodRedraw.lists.length === 2 && qaMethodRedraw.lists.every(list => list.querySelectorAll('[data-subscription-server]').length === ${servers.length})`,
      'Opened subscription in proxy and rule');
    const drag = await evaluate(`(() => {
      const {root} = qaMethodRedraw;
      const card = root.querySelector('[data-method-id=${subscription}]');
      const heading = card.querySelector('.kedrtm-method-heading');
      const rows = [...card.querySelectorAll('[data-subscription-server]')];
      heading.scrollIntoView({block:'center'});
      const rect = heading.getBoundingClientRect();
      const pointer = {pointerId:11, pointerType:'mouse', button:0, buttons:1, bubbles:true,
        clientX:rect.left + 6, clientY:rect.top + rect.height / 2};
      heading.dispatchEvent(new PointerEvent('pointerdown', pointer));
      const start = performance.now();
      heading.dispatchEvent(new PointerEvent('pointermove', {...pointer, clientX:pointer.clientX + 12}));
      const preview = root.querySelector('.kedrtm-proxy-drag-preview');
      const visible = (preview?.getBoundingClientRect().width || 0) > 0;
      const layoutMs = Math.round((performance.now() - start) * 100) / 100;
      const title = preview?.querySelector('h4')?.textContent === heading.querySelector('h4').textContent;
      const previewRows = preview?.querySelectorAll('[data-subscription-server]').length ?? -1;
      window.dispatchEvent(new KeyboardEvent('keydown', {key:'Escape'}));
      return {visible, title, previewRows, layoutMs,
        cancelled:!root.querySelector('.kedrtm-proxy-drag-preview'),
        retained:rows.length === ${servers.length} && rows.every(row => card.contains(row)),
        opened:card.querySelector('details').open};
    })()`);
    await evaluate("qaMethodRedraw.previous.querySelector('[data-method-action=start]').click()");
    await until(`(() => {
      const {root, selector} = qaMethodRedraw;
      const card = root.querySelector(selector);
      return !card.querySelector('[data-method-action=start]') &&
        !!card.querySelector('[data-method-action=stop-method]:enabled');
    })()`, 'New proxy runtime state');
    return {...await evaluate(`(() => {
      const {root, lists, siblings, previous, selector} = qaMethodRedraw;
      const card = root.querySelector(selector);
      return {retained:siblings.filter(node => root.contains(node)).length, total:siblings.length,
        subscriptions:lists.filter(list => root.contains(list) && list.open).length,
        updated:card !== previous && !card.querySelector('[data-method-action=start]')};
    })()`), drag, actions, reads};
  } finally {
    setFixture(null);
    await evaluate('window.qaMethodRedraw?.root.remove(); delete window.qaMethodRedraw');
  }
};
