module.exports = async function checkVpnFeedback({evaluate, until, setFixture}) {
  const pending = [];
  const user = {id:'qa_vpn', name:'QA user', use_kedrtm:false};
  const initial = {installed:true, configured:true, network:{}, users:[user]};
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
    return {toggleImmediate, addImmediate};
  } finally {
    for (const request of pending) request.resolve(initial);
    setFixture(null);
    await evaluate(`${host}?.remove()`);
  }
};
