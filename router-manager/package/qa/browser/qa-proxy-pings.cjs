module.exports = async function checkProxyPings({evaluate, until, wait, metrics, setFixture}) {
  const batches = [];
  let release, hold = true;
  setFixture((ids, reply) => {
    batches.push(ids);
    const send = () => reply(Object.fromEntries(ids.map(id => [id, {
      rtt_ms: id.endsWith('--s0') ? null : Number(id.split('--s')[1]) + 1
    }])));
    if (hold) { hold = false; release = send; }
    else send();
  });
  async function waitForRequest() {
    for (let i = 0; i < 100 && !release; i++) await wait(50);
    if (!release) throw Error('Missing fixture ping request');
  }
  function resume() { const send = release; release = null; send(); }
  try {
    await evaluate(`(async () => {
      const url = performance.getEntriesByType('resource').map(e => e.name)
        .find(name => /\\/routermanager\\/methods_v\\d+\\.js(?:\\?|$)/.test(name));
      const page = await L.require('routermanager.' + url.match(/(methods_v\\d+)\\.js/)[1]);
      function subscription(id, count) {
        const servers = Array.from({length:count}, (_, i) => ({id:'s'+i, label:'Server '+i,
          enabled:true, server:'127.0.0.1', port:4400+i, transport:'tcp'}));
        return {id, label:id, kind:'vless_subscription', enabled:true, subscription:{servers}};
      }
      const methods = [subscription('qa_batch_a',256), subscription('qa_batch_b',32), subscription('qa_batch_c',16)];
      const route = {explicit:true, method:methods[0].id, failover:[methods[0].id]};
      const root = page.render({policy:{methods, revision:'qa'},
        routing:{methods, categories:[{id:'qa_batch_rule', tcp:route, udp:route}]}});
      document.body.append(root);
      const lists = id => [...root.querySelectorAll('[data-subscription=qa_batch_'+id+']')];
      window.qaBatch = {root, lists};
      if (lists('a').length !== 2) throw Error('Missing proxy and rule subscriptions');
      for (const list of lists('a')) list.open = true;
    })()`);
    await waitForRequest();
    await until("qaBatch.lists('a').every(list => list.querySelectorAll('[data-subscription-ping]').length === 256)", 'Expanded subscriptions');
    await evaluate(`(() => {
      const counts = qaBatch.counts = {labelWrites:0, dotWrites:0};
      qaBatch.observer = new MutationObserver(changes => {
        for (const m of changes) {
          if (m.target.dataset?.subscriptionPing && m.type === 'childList') counts.labelWrites++;
          if (m.target.dataset?.proxyTunnel && m.type === 'attributes') counts.dotWrites++;
        }
      });
      qaBatch.observer.observe(qaBatch.root, {subtree:true, childList:true, attributes:true});
    })()`);
    const taskSeconds = async () => (await metrics()).metrics.find(entry => entry.name === 'TaskDuration').value;
    const start = await taskSeconds();
    resume();
    await until(`qaBatch.lists('a').every(list => list.querySelector('[data-subscription-ping$="--s255"]').textContent.startsWith('256'))`, 'Last ping result in both cards');
    const taskMs = Math.round(((await taskSeconds()) - start) * 1000);
    const counts = await evaluate(`(() => {
      qaBatch.observer.disconnect();
      const timeouts = qaBatch.lists('a').every(list => list.querySelector('[data-subscription-ping$="--s0"]').classList.contains('kedrtm-ping-timeout'));
      return {...qaBatch.counts, timeouts};
    })()`);
    hold = true;
    await evaluate(`qaBatch.lists('a').forEach(l => l.open = false); qaBatch.lists('b')[0].open = true`);
    await waitForRequest();
    await evaluate(`qaBatch.lists('b')[0].open = false; qaBatch.lists('c')[0].open = true`);
    await until("!!qaBatch.lists('c')[0].querySelector('[data-subscription-ping]')", 'Replacement subscription opened');
    resume();
    await until(`qaBatch.lists('c')[0].querySelector('[data-subscription-ping$="--s15"]').textContent.startsWith('16')`, 'Replacement subscription measured');
    const ids = batches.flat();
    const result = {...counts, taskMs, batchSize:Math.max(...batches.map(batch => batch.length)),
      unique:new Set(ids).size, requested:ids.length, closed:ids.filter(id => id.startsWith('qa_batch_b--')).length};
    if (!result.timeouts || result.batchSize !== 8 || result.requested !== 280 || result.unique !== 280 ||
        result.closed !== 8 || result.labelWrites !== 512 || result.dotWrites !== 0)
      throw Error('Proxy ping batches: '+JSON.stringify(result));
    return result;
  } finally {
    release?.();
    setFixture(null);
    await evaluate('window.qaBatch?.observer?.disconnect(); window.qaBatch?.root.remove(); delete window.qaBatch');
  }
};
