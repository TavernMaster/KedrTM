module.exports = async function checkVpnFeedback({evaluate, until, setFixture}) {
  const pending = [];
  const user = {id:'qa_vpn', name:'QA user', use_kedrtm:false};
  const initial = {installed:true, configured:true, system_proxy_supported:true, limits_supported:true,
    proxies:[{id:'relay',label:'QA relay',enabled:true}], network:{subscription_host:'vpn.example.org'}, users:[user]};
  setFixture((method, params) => method === 'vpn_action'
    ? new Promise(resolve => pending.push({params, resolve})) : undefined);
  const host = "document.querySelector('[data-qa-vpn-feedback]')";
  const form = `${host}.querySelector('.kedrtm-vpn-user-add')`;
  const row = `${host}.querySelector('.kedrtm-vpn-users .kedrtm-vpn-user')`;
  const checkbox = `${row}.querySelector('input[type=checkbox]')`;
  const visibleProgress = scope => `!!${scope}.querySelector('progress:indeterminate:not([hidden])')?.getClientRects().length`;
  async function respond(index, action, value, result) {
    for (let attempt = 0; !pending[index] && attempt < 100; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    const request = pending[index];
    if (request?.params.action !== action || request.params.value !== value)
      throw Error(`Expected VPN action ${action}, received ${JSON.stringify(request?.params)}`);
    request.resolve(result);
  }
  try {
    await evaluate(`(async () => {
      const path = performance.getEntriesByType('resource').map(e => e.name)
        .find(name => /\\/routermanager\\/vpn_v\\d+\\.js(?:\\?|$)/.test(name));
      const module = path.match(/(vpn_v\\d+)\\.js/)[1];
      const vpn = await L.require('routermanager.' + module);
      document.body.append(E('div', {class:'kedrtm', 'data-qa-vpn-feedback':''}, vpn.render(${JSON.stringify(initial)})));
    })()`);
    const toggleImmediate = await evaluate(`(() => {
      ${checkbox}.click();
      return ${visibleProgress(row)} && ${checkbox}.disabled && ${form}.querySelector('button').disabled;
    })()`);
    const togglePayload = JSON.stringify({id:user.id, use_kedrtm:true});
    await respond(0, 'user_egress', togglePayload, {error:'qa route save failed'});
    await until(`!${checkbox}.disabled && !${checkbox}.checked && !(${visibleProgress(row)}) &&
      ${row}.querySelector('[role=status].error')?.textContent === 'qa route save failed'`, 'VPN route failure recovery');
    await evaluate(`${checkbox}.click()`);
    const updated = {...initial, users:[{...user, use_kedrtm:true}]};
    await respond(1, 'user_egress', togglePayload, updated);
    await until(`!${checkbox}.disabled && ${checkbox}.checked && !(${visibleProgress(row)})`, 'VPN route saved');
    const addImmediate = await evaluate(`(() => {
      ${form}.querySelector('input').value = 'QA new user';
      ${form}.querySelector('button').click();
      return ${visibleProgress(form)} && ${form}.querySelector('button').disabled && ${checkbox}.disabled;
    })()`);
    await respond(2, 'add', 'QA new user', {...updated, users:[...updated.users, {id:'qa_new', name:'QA new user'}]});
    await until(`!(${visibleProgress(form)}) && !${form}.querySelector('button').disabled &&
      ${form}.querySelector('[role=status]')?.textContent === _('Пользователь добавлен') &&
      ${host}.querySelector('.kedrtm-vpn-users').textContent.includes('QA new user')`, 'VPN user added');
    const proxy = `${row}.querySelector('[name=system_proxy]')`;
    const ignore = `${row}.querySelector('.kedrtm-system-ignore input')`;
    const route = {method:'relay', ignore_rules:false};
    const choose = `(() => {
      ${proxy}.value = 'relay';
      ${proxy}.dispatchEvent(new Event('change'));
    })()`;
    const payload = system_proxy => JSON.stringify({id:user.id, system_proxy});
    await evaluate(choose);
    await respond(3, 'user_proxy', payload(route), {error:'qa save failed'});
    await until(`!${proxy}.disabled && !${proxy}.value && ${ignore}.disabled`, 'VPN proxy failure recovery');
    await evaluate(choose);
    await respond(4, 'user_proxy', payload(route), {...updated,users:[{...updated.users[0],system_proxy:route}]});
    await until(`${proxy}.value === 'relay' && !${ignore}.disabled && !${ignore}.checked`, 'VPN proxy saved');
    await evaluate(`${ignore}.click()`);
    const forced = {...route, ignore_rules:true};
    await respond(5, 'user_proxy', payload(forced), {...updated,users:[{...updated.users[0],system_proxy:forced}]});
    await until(`!${ignore}.disabled && ${ignore}.checked`, 'VPN forced proxy saved');
    await evaluate(`(() => {
      ${proxy}.value = '';
      ${proxy}.dispatchEvent(new Event('change'));
    })()`);
    await respond(6, 'user_proxy', payload(null), updated);
    await until(`!${proxy}.disabled && !${proxy}.value && ${ignore}.disabled && ${checkbox}.checked`,
      'Removing the exception restores ordinary routing');
    const limits = {expires_at:1800000000, limit_bytes:100e9, used_bytes:100e9, exhausted:true};
    const limited = {...updated,users:[{...updated.users[0],limits}]};
    setFixture((method, params) => method === 'vpn_read' ? limited :
      new Promise(resolve => pending.push({params, resolve})));
    await evaluate(`${row}.querySelectorAll('.kedrtm-vpn-user-actions button')[1].click()`);
    const panel = "document.querySelector('.modal .kedrtm-vpn-limits')";
    await until(`${panel}?.querySelector('[name=reset_usage]') && ${panel}.querySelector('[data-blocked=true]')`, 'VPN quota exhausted');
    await evaluate(`(() => {
      const form = ${panel};
      form.elements.extend_days.value = '30';
      form.elements.limit_gb.value = '150';
      form.elements.reset_usage.checked = true;
      form.querySelector('button[type=submit]').click();
    })()`);
    await respond(7, 'user_limits', JSON.stringify({id:user.id, extend_days:30, clear_expiry:false,
      limit_bytes:150e9, reset_usage:true}), {...updated, users:[{...updated.users[0],
      limits:{expires_at:1802592000, limit_bytes:150e9, used_bytes:0}}]});
    await until(`!${panel} && ${row}.querySelector('.kedrtm-vpn-summary')?.textContent.includes('150')`, 'VPN quota renewed');
    const link = 'vless://test@vpn.example.org:18443';
    const subscription = 'https://vpn.example.org:18444/sub/' + 'a'.repeat(64);
    const jsonSubscription = subscription + '.json';
    const short = 'https://vpn.example.org:18444/api/sub/_-BU_nrgy23GXDr5';
    for (const [result, expectedUrl] of [
      [{link, subscription:short, json_subscription:jsonSubscription}, short],
      [{link, subscription, json_subscription:jsonSubscription}, subscription],
      [{link, subscription}, subscription],
      [{link, subscription:null, json_subscription:null}, null]
    ]) {
      setFixture((method, params) => method === 'vpn_share' && params.id === user.id
        ? result : undefined);
      await evaluate(`${row}.querySelector('.kedrtm-vpn-user-actions button').click()`);
      await until("!!document.querySelector('#kedrtm-vpn-share-vless')", 'VPN links');
      const valid = await evaluate(`(async () => {
        const panel = document.querySelector('.modal .kedrtm-vpn-share');
        const fields = [...panel.querySelectorAll('input')];
        const url = ${JSON.stringify(expectedUrl)};
        const actions = panel.querySelectorAll('.kedrtm-vpn-share-actions button');
        const ok = fields.length === (url ? 2 : 1) && fields.every(field => field.readOnly) &&
          fields[0].value === ${JSON.stringify(link)} && actions.length === (url ? 3 : 2) &&
          (!url || (fields[1].labels[0]?.textContent === _('Подписка') && fields[1].value === url));
        let copied = null;
        if (ok && url) {
          const previous = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
          try {
            Object.defineProperty(navigator, 'clipboard', {configurable:true,
              value:{writeText:async value => { copied = value; }}});
            fields[1].closest('.kedrtm-vpn-share-row').querySelector('button').click();
            await Promise.resolve();
          } finally {
            if (previous) Object.defineProperty(navigator, 'clipboard', previous);
            else delete navigator.clipboard;
          }
        }
        panel.querySelector('.kedrtm-vpn-share-actions button:last-child').click();
        return ok && copied === url;
      })()`);
      if (!valid) throw Error('Invalid VPN subscription field or actions');
      await until("!document.body.classList.contains('modal-overlay-active')", 'VPN links closed');
    }
    return {toggleImmediate, addImmediate, shareLinks:true};
  } finally {
    for (const request of pending) request.resolve(initial);
    setFixture(null);
    await evaluate(`${host}?.remove()`);
  }
};
