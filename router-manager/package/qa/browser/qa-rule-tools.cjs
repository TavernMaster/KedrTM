const assert = require('node:assert/strict');

async function setup(model) {
  const installed = performance.getEntriesByType('resource').map(e => e.name.match(/\/routermanager\/(\w+_v\d+)\.js/)?.[1]);
  const page = prefix => L.require('routermanager.' + installed.find(name => name?.startsWith(prefix)));
  const [catalog, methods, panel] = await Promise.all([page('own_catalog_v'), page('methods_v'), L.require('routermanager.journal.app_v2')]);
  const editor = catalog.render(model);
  const proxies = methods.render({policy:{methods:model.methods, revision:model.revision}, routing:model});
  const journal = E('div', {class:'router-panel'});
  journal.innerHTML = await (await fetch(L.resource('routermanager/journal/dashboard_v1.html'))).text();
  const root = E('div', {class:'kedrtm'}, [editor, proxies, journal]);
  document.body.append(root);
  const now = Math.floor(Date.now()/1000);
  const mock = async tab => ({ok:true, json:async () => ({
    now, devices:[], routes:[], total:1, collections:[], health:{api:true, conntrack:true, capture:true, sampled:now},
    stats:{active:1, direct:1, stored:1, dns:1, vpn:0, zapret:0, download_rate:0, upload_rate:0},
    rows:[tab === 'dns' ? {host:'dns.example.', device:'QA', answers:['198.18.1.1','2001:db8::1'], qtype:'A',
      status:'OK', latency:1, time:now} : {host:'WWW.Example.', device:'QA', route:'DIRECT', network:'tcp',
      first_seen:now, last_seen:now, destination_ip:'192.0.2.1', download:0, upload:0, download_rate:0}]
  })});
  panel.start(journal, mock, null, (cell,row) => catalog.journalAction(cell,row,() => editor));
  window.qaTools = {root, journal, editor, proxies, area:() => editor.querySelector('[data-user-addresses]'),
    modal:selector => document.querySelector('.modal ' + selector)};
  return true;
}

module.exports = async function checkRuleTools({evaluate, until, setFixture}) {
  const model = {revision:'qa-tools', methods:[{id:'qa_proxy',label:'QA proxy',kind:'socks',enabled:true}],
    categories:[{id:'qa_list', label:'QA list', tcp:{explicit:true,method:'qa_proxy',failover:['qa_proxy']},
      udp:{method:'direct',failover:[]}}],
    core:{phase:'active',api_ready:true,capture_applied:true}};
  const svg = '<svg width="20" height="20" xmlns="http://www.w3.org/2000/svg"><circle cx="10" cy="10" r="10"/></svg>';
  const writes = [], previews = [], icons = [];
  setFixture((method, params) => {
    if (method === 'routing_read') return model;
    if (method === 'rule_read' && params.id === 'qa_list') return {id:params.id, revision:'one',
      policy_revision:model.revision, user_rules:[{domain_suffix:['keep.example']}, ...(writes.length ? [{domain:['www.example']}] : [])],
      ruleset:{rules:[{domain:['upstream.example']}]}};
    if (method === 'rule_preview' && params.id === 'qa_list') {
      previews.push(params);
      return {policy_revision:model.revision};
    }
    if (method === 'job_submit' && params.revision === model.revision) {
      writes.push(params);
      return {job:'qa-tools-job'};
    }
    if (method === 'job_status' && params.job === 'qa-tools-job') return {action:'rule_edit',phase:'applied'};
    if (method === 'icon_favicon') return params.url === 'qa.example' ?
      {mime:'image/svg+xml',data:Buffer.from(svg).toString('base64')} : {error:'invalid'};
    if (method === 'icon_save') {
      icons.push(params);
      return {saved:true,sha256:'qa-icon'};
    }
    if (['rule_icon','proxy_icon'].includes(method)) return {sha256:'qa-icon',data:icons[0]?.data};
    if (method === 'proxy_ping') return {};
  });
  const run = script => evaluate("(() => {const {editor,proxies,area,journal,modal}=window.qaTools;" + script + "})()");
  try {
    await evaluate('(' + setup.toString() + ')(' + JSON.stringify(model) + ')');
    await until("qaTools.area() && qaTools.journal.querySelector('.kedrtm-journal-add') !== null", 'Editor and connections', 15000);
    const lines = await run(`
      const input = area(), before = input.value;
      if (before !== 'keep.example\\n' || !editor.querySelector('[data-source-addresses]').value.endsWith('\\n')) return false;
      input.focus();
      input.setSelectionRange(before.length,before.length);
      document.execCommand('insertText', false, 'a');
      document.execCommand('insertText', false, 'b');
      if (input.value !== before + 'ab\\n' || input.selectionStart !== before.length+2) return false;
      input.select();
      document.execCommand('insertText', false, 'one.example\\ntwo.example');
      if (input.value !== 'one.example\\ntwo.example\\n') return false;
      input.value = 'keep.example';
      input.dispatchEvent(new Event('input'));
      if (input.value !== before) return false;
      editor.openCreate();
      const created = modal('textarea');
      created.value = 'a.example\\nb.example';
      created.dispatchEvent(new InputEvent('input',{inputType:'insertFromPaste'}));
      const ok = created.value === 'a.example\\nb.example\\n';
      modal('.right button').click();
      return ok;
    `);
    assert.ok(lines);
    for (const [target, button] of [['rule','editor.querySelector("[data-rule-icon]")'], ['proxy','proxies.querySelector("[data-proxy-icon]")']]) {
      await run(button + ".click();const field=modal('[data-icon-site]');field.value='qa.example';field.dispatchEvent(new Event('input'));modal('[data-icon-fetch]').click()");
      await until("qaTools.modal('[data-icon-save]')?.disabled === false", target + ' favicon preview', 10000);
      await run("modal('[data-icon-save]').click()");
      await until("!document.body.classList.contains('modal-overlay-active')", target + ' save', 10000);
      assert.equal(icons.at(-1).target, target);
      const png = Buffer.from(icons.at(-1).data, 'base64');
      assert.equal(png.readUInt32BE(16), 48);
      assert.equal(png.readUInt32BE(20), 48);
    }
    async function openJournalRule() {
      await run("journal.querySelector('.kedrtm-journal-add').click()");
      await until("qaTools.modal('[data-journal-rule]')?.options.length === 2", 'Journal rule list', 10000);
      await run("const rule=modal('[data-journal-rule]');rule.value='qa_list';rule.dispatchEvent(new Event('change'))");
    }
    const save = () => run("modal('[data-journal-save]').click()");
    const cancel = () => run("modal('.kedrtm-form-actions button').click()");
    await run("area().value += 'draft.example';area().dispatchEvent(new Event('input'))");
    await openJournalRule();
    await save();
    await until("qaTools.modal('[role=status]')?.textContent.includes('черновик')", 'Unsaved addresses protected', 5000);
    assert.equal(writes.length, 0);
    await cancel();
    assert.equal(await run('return area().value'), 'keep.example\ndraft.example\n');
    await run("area().value='keep.example';area().dispatchEvent(new Event('input'))");
    await openJournalRule();
    assert.equal(await run("return !journal.querySelector('dialog[open]') && modal('[data-journal-address]').value === '=www.example'"), true);
    await save();
    await until("qaTools.area()?.value.includes('=www.example')", 'Refresh updated editor', 10000);
    assert.equal(writes.length, 1);
    assert.equal(writes[0].action, 'rule_edit');
    assert.ok(writes[0].apply);
    assert.deepEqual(JSON.parse(writes[0].arguments),previews[0]);
    assert.equal(previews[0].value, 'keep.example\n=www.example');
    await openJournalRule();
    await save();
    await until("qaTools.modal('[role=status]')?.textContent.includes('уже есть')", 'Duplicate address', 5000);
    assert.equal(writes.length, 1);
    await cancel();
    await run("journal.querySelector('[data-tab=dns]').click()");
    await until("qaTools.journal.querySelector('tbody').textContent.includes('dns.example')", 'DNS results', 10000);
    await run("journal.querySelector('.kedrtm-journal-add').click()");
    assert.deepEqual(await run("return [...modal('[data-journal-address]').options].map(item=>item.value)"), ['=dns.example','2001:db8::1/128']);
    await cancel();
    return {lines, favicon:icons.map(icon=>icon.target), journal:true, dns:true, draft:true, duplicate:true};
  } finally {
    setFixture(null);
    await evaluate('window.qaTools?.root.remove();delete window.qaTools');
  }
};
