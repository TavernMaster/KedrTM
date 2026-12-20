const assert = require('node:assert/strict');

async function setup(model) {
  const installed = performance.getEntriesByType('resource').map(e => e.name.match(/\/routermanager\/(\w+_v\d+)\.js/)?.[1]);
  const page = prefix => L.require('routermanager.' + installed.find(name => name?.startsWith(prefix)));
  const [catalog, methods, panel, connections] = await Promise.all([page('own_catalog_v'), page('methods_v'),
    L.require('routermanager.journal.app_v3'), L.require('routermanager.journal.connections_v3')]);
  const editor = catalog.render(model);
  const proxies = methods.render({policy:{methods:model.methods, revision:model.revision}, routing:model});
  const journal = E('div', {class:'router-panel'});
  journal.innerHTML = await (await fetch(L.resource('routermanager/journal/dashboard_v1.html'))).text();
  const root = E('div', {class:'kedrtm'}, [editor, proxies, journal]);
  document.body.append(root);
  await new Promise((resolve, reject) => journal.prepend(E('link', {rel:'stylesheet',
    href:connections.stylesheet(), load:resolve, error:reject})));
  const now = Math.floor(Date.now()/1000);
  const rows = tab => {
    const row = tab === 'dns' ? {host:'dns.example.', device:'QA', answers:['198.18.1.1','2001:db8::1'], qtype:'A',
      status:'OK', latency:1, time:now} : {host:'WWW.Example.', device:'QA', route:'DIRECT', network:'tcp',
      first_seen:now, last_seen:now, destination_ip:'192.0.2.1', download:0, upload:0, download_rate:0};
    return [row, {...row, route:'', kind:'unknown', collection:'YouTube', collection_tags:['catalog-youtube_zapret_local_domains_ruleset'],
      host:'long-subdomain.'.repeat(6) + 'example.org', failed:true, failure_reason:'TCP не получил ответа при установлении соединения'}];
  };
  const mock = async tab => ({ok:true, json:async () => ({
    now, devices:[], routes:[], total:2, collections:[], health:{api:true, conntrack:true, capture:true, sampled:now},
    stats:{active:2, direct:2, stored:2, dns:2, vpn:0, zapret:0, download_rate:0, upload_rate:0},
    rows:rows(tab)
  })});
  panel.start(journal, mock, null, catalog.journalActions(() => editor));
  window.qaTools = {root, journal, editor, proxies, area:() => editor.querySelector('[data-user-addresses]'),
    modal:selector => document.querySelector('.modal ' + selector)};
  return true;
}

module.exports = async function checkRuleTools({evaluate, until, setFixture, viewport}) {
  const model = {revision:'qa-tools', methods:[{id:'qa_proxy',label:'QA proxy',kind:'socks',enabled:true}],
    devices:[{ip:'192.0.2.50',label:'Device with a long name on a narrow screen'}],
    categories:[{id:'qa_list', label:'QA list', tcp:{explicit:true,method:'qa_proxy',failover:['qa_proxy']},
      udp:{method:'direct',failover:[]}},
      {id:'qa_ip',label:'192.0.2.2/32'}, {id:'qa_ip6',label:'2001:db8::2/128'},
      {id:'youtube'}, {id:'youtube_zapret_user_domains_ruleset'}, {id:'youtube_zapret_local_domains_ruleset'},
      {id:'discord'}, {id:'discord_zapret_local_domains_ruleset'}],
    core:{phase:'active',api_ready:true,capture_applied:true}};
  const svg = '<svg width="20" height="20" xmlns="http://www.w3.org/2000/svg"><circle cx="10" cy="10" r="10"/></svg>';
  const writes = [], icons = [];
  setFixture((method, params) => {
    if (method === 'routing_read') return model;
    if (method === 'rule_read' && params.id === 'qa_list') return {id:params.id, revision:'one',
      policy_revision:model.revision, user_rules:[{domain_suffix:['keep.example']}],
      journal_addresses:model.categories[0].journal_addresses, ruleset:{rules:[{domain:['upstream.example']},
        {rules:[{ip_cidr:['192.0.2.1/32','192.0.2.0/24','2001:db8::1/128','2001:db8::/32']}]}]}};
    if (method === 'job_submit' && params.revision === model.revision) {
      writes.push(params);
      const {id, address, clear} = JSON.parse(params.arguments);
      for (const item of model.categories) {
        item.journal_addresses = (item.journal_addresses || []).filter(key => key !== address);
        if (!clear && item.id === id) item.journal_addresses.push(address);
      }
      return {job:'qa-tools-job'};
    }
    if (method === 'job_status' && params.job === 'qa-tools-job') return {action:'rule_pin',phase:'applied'};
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
  const checkJournalButtons = async () => assert.ok(await run(`
    const buttons = [...journal.querySelectorAll('tbody .kedrtm-journal-rule')];
    const headings = [...journal.querySelectorAll('thead th')].map(th => th.textContent.trim());
    const index = headings.findIndex(title => title.startsWith('Правило'));
    return (index === 3 || index === 4 && headings[3].startsWith('Прокси')) &&
      !journal.querySelector('.kedrtm-journal-add,.device-icon') && buttons.length === 2 &&
      buttons[0].textContent === 'Выбрать правило' && buttons[1].textContent === 'YouTube' && buttons.every(button => {
        const td = button.closest('td'), box = button.getBoundingClientRect(), cell = td.getBoundingClientRect();
        return td.cellIndex === index && box.left >= cell.left && box.right <= cell.right + 1 &&
          button.offsetWidth === buttons[0].offsetWidth && box.height >= 28 && box.height < 80 &&
          button.scrollWidth <= button.clientWidth;
      });
  `), 'Rule controls must fit in the rule column for connections and DNS');
  try {
    await evaluate('(' + setup.toString() + ')(' + JSON.stringify(model) + ')');
    await until("qaTools.area() && qaTools.journal.querySelector('.kedrtm-journal-rule') !== null", 'Editor and connections', 15000);
    await checkJournalButtons();
    const initialRuleWidth = await run("return journal.querySelector('.kedrtm-journal-rule').offsetWidth");
    await until("!!qaTools.journal.querySelector('tbody tr:nth-child(2) .state .scrolling')", 'Long connection state', 5000);
    assert.ok(await run(`
      if (matchMedia('(prefers-reduced-motion: reduce)').matches) return true;
      const text = journal.querySelector('tbody tr:nth-child(2) td:nth-child(3) .scrolling');
      const animation = text.getAnimations()[0];
      const {delay, duration} = animation.effect.getTiming();
      const position = fraction => {
        animation.currentTime = delay + duration * fraction;
        return text.getBoundingClientRect().left;
      };
      const start = position(2), end = position(1);
      return end < start && position(.95) === end && position(1.05) === end &&
        position(1.95) < start && position(2.05) < start;
    `), 'Long domains must pause at the suffix and reverse immediately at the start');
    assert.equal(await run(`
      const rows=journal.querySelectorAll('tbody tr');
      const direct=rows[0].cells[3].querySelector('.badge');
      const ok=direct.textContent==='DIRECT' && direct.offsetHeight<35 && rows[1].cells[3].textContent==='—' &&
        !rows[0].querySelector('.scrolling') && !!rows[1].cells[2].querySelector('.scrolling');
      rows[1].querySelector('.kedrtm-journal-rule').click();
      return ok;
    `), true);
    await until("!!qaTools.modal('[data-journal-rule] summary')", 'Existing rule list', 10000);
    assert.ok(await run(`
      const ok=!modal('details[open]') && modal('.kedrtm-journal-current').textContent.includes('YouTube');
      modal('[data-rule-category=Streaming] summary').click();
      return ok;
    `));
    await until("qaTools.modal('[data-rule-pick=youtube]')?.getAttribute('aria-current') === 'true'", 'Current rule marked', 5000);
    await run("modal('[data-journal-cancel]').click()");
    const lines = await run(`
      const input = area(), before = input.value;
      if (before !== 'keep.example\\n' || editor.querySelector('[data-source-addresses]').value !==
          '=upstream.example\\n192.0.2.1\\n192.0.2.0/24\\n2001:db8::1\\n2001:db8::/32\\n') return false;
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
      await run("journal.querySelector('.kedrtm-journal-rule').click()");
      await until("!!qaTools.modal('[data-journal-rule] summary')", 'Journal rule list', 10000);
      assert.equal(await run(`
        const list=modal('[data-journal-rule]'), box=modal('.kedrtm-journal-picker');
        return modal('input[type=checkbox]').checked && !modal('select') && !list.querySelector('details[open]') &&
          list.querySelectorAll('details').length === 4 && modal('[data-journal-save]').disabled && !modal('[data-journal-clear]').offsetWidth &&
          !box.textContent.includes('Мои адреса') && box.scrollWidth <= box.clientWidth &&
          modal('input[type=search]').getBoundingClientRect().right <= box.getBoundingClientRect().right + 1;
      `), true);
      await run("modal('[data-rule-category=Custom] summary').click()");
      await until("!!qaTools.modal('[data-rule-pick=qa_list]')", 'Expand custom rules', 5000);
      await run("modal('[data-rule-pick=qa_list]').click()");
    }
    const save = () => run("modal('[data-journal-save]').click()");
    const cancel = () => run("modal('[data-journal-cancel]').click()");
    await run("area().value += 'draft.example';area().dispatchEvent(new Event('input'))");
    await openJournalRule();
    await save();
    await until("qaTools.modal('[role=status]')?.textContent.includes('черновик')", 'Unsaved addresses protected', 5000);
    assert.equal(writes.length, 0);
    await cancel();
    assert.equal(await run('return area().value'), 'keep.example\ndraft.example\n');
    await run("area().value='keep.example';area().dispatchEvent(new Event('input'))");
    await openJournalRule();
    assert.equal(await run(`
      const address=modal('[data-journal-address]');
      return !journal.querySelector('dialog[open]') && address.textContent === 'www.example' &&
        !address.matches('input,select,textarea') && !address.isContentEditable;
    `), true);
    await save();
    await until("qaTools.journal.querySelector('.kedrtm-journal-rule').dataset.pinned === 'true'", 'Pin applied', 10000);
    assert.equal(await run("return journal.querySelector('.kedrtm-journal-rule').textContent"), 'QA list');
    const pinnedWidths = await run("return [...journal.querySelectorAll('tbody .kedrtm-journal-rule')].map(b=>b.offsetWidth)");
    assert.ok(pinnedWidths.length === 2 && pinnedWidths[0] === pinnedWidths[1] && pinnedWidths[0] < initialRuleWidth,
      'Both rule buttons should shrink when the longest visible label gets shorter');
    assert.equal(writes.length, 1);
    assert.equal(writes[0].action, 'rule_pin');
    assert.ok(writes[0].apply);
    assert.deepEqual(JSON.parse(writes[0].arguments), {id:'qa_list',address:'www.example',clear:false});
    await until("qaTools.area()?.value === 'keep.example\\nwww.example\\n'", 'Journal address appended', 10000);
    assert.ok(await run("return !editor.querySelector('.kedrtm-journal-pins') && !editor.textContent.includes('Закреплено в журнале')"));
    await run("journal.querySelector('.kedrtm-journal-rule').click()");
    await until("!!qaTools.modal('[data-journal-clear]:not([hidden])')", 'Reset available', 10000);
    assert.equal(await run("return modal('[data-journal-save]').disabled && !modal('details[open]')"), true);
    await run(`
      const search=modal('input[type=search]');
      search.value='youtube';
      search.dispatchEvent(new Event('input'));
      modal('[data-rule-pick=youtube]').click();
    `);
    await save();
    await until("qaTools.journal.querySelector('.kedrtm-journal-rule').textContent === 'YouTube'", 'Pin moved', 10000);
    await until("qaTools.area()?.value === 'keep.example\\n'", 'Moved address removed from previous rule', 10000);
    assert.deepEqual(JSON.parse(writes[1].arguments), {id:'youtube',address:'www.example',clear:false});
    await run("journal.querySelector('.kedrtm-journal-rule').click()");
    await until("!!qaTools.modal('[data-journal-clear]:not([hidden])')", 'Reset after move', 10000);
    await run("modal('[data-journal-clear]').click()");
    await until("qaTools.journal.querySelector('.kedrtm-journal-rule').dataset.pinned === 'false'", 'Pin cleared', 10000);
    assert.deepEqual(JSON.parse(writes[2].arguments), {id:'youtube',address:'www.example',clear:true});
    await openJournalRule();
    assert.equal(await run(`
      const search=modal('input[type=search]');
      const find=value=>{search.value=value;search.dispatchEvent(new Event('input'))};
      find('ip-адреса');
      if (!modal('[data-journal-save]').disabled || !modal('details[open]') ||
          modal('[data-rule-pick=qa_ip] small').textContent!=='192.0.2.2' ||
          modal('[data-rule-pick=qa_ip6] small').textContent!=='2001:db8::2') return false;
      for (const service of ['youtube', 'discord']) {
        find(service);
        const rules=modal('[data-journal-rule]').querySelectorAll('[data-rule-pick]');
        if (rules.length !== 1 || rules[0].dataset.rulePick !== service) return false;
        rules[0].click();
        if (modal('input[name=journal-source]') || modal('[data-journal-save]').disabled) return false;
      }
      find('missing-rule');
      return !modal('details') && modal('[data-journal-save]').disabled;
    `), true);
    await cancel();
    await run("journal.querySelector('[data-tab=dns]').click()");
    await until("qaTools.journal.querySelector('tbody').textContent.includes('dns.example')", 'DNS results', 10000);
    await checkJournalButtons();
    await run("journal.querySelector('.kedrtm-journal-rule').click()");
    assert.equal(await run("return modal('[data-journal-address]').textContent"), 'dns.example');
    await cancel();
    await run("journal.querySelector('tbody tr').click()");
    assert.deepEqual(await run(`
      const choices=[...journal.querySelectorAll('dialog[open] .kedrtm-journal-targets button')];
      choices.at(-1).click();
      return choices.map(button=>button.textContent);
    `), ['dns.example','2001:db8::1']);
    assert.equal(await run("return modal('[data-journal-address]').textContent"), '2001:db8::1');
    assert.equal(await run("return !modal('input[type=checkbox]') && !journal.querySelector('dialog[open]')"), true);
    await until("!!qaTools.modal('[data-rule-category=Custom] summary')", 'DNS rule list', 10000);
    await run("modal('[data-rule-category=Custom] summary').click()");
    await until("!!qaTools.modal('[data-rule-pick=qa_list]')", 'Expand DNS choices', 5000);
    await run("modal('[data-rule-pick=qa_list]').click()");
    await save();
    await until("!document.body.classList.contains('modal-overlay-active') && qaTools.area() !== null", 'IPv6 pin', 10000);
    assert.equal(writes.length, 4);
    assert.deepEqual(JSON.parse(writes[3].arguments), {id:'qa_list',address:'2001:db8::1',clear:false});
    await until("qaTools.area()?.value === 'keep.example\\n2001:db8::1\\n'", 'IPv6 appended without prefix', 10000);
    await run("journal.querySelector('.kedrtm-journal-rule').click()");
    await until("!!qaTools.modal('[data-rule-category=Custom] summary')", 'Choose exact DNS address', 10000);
    assert.ok(await run("return modal('input[type=checkbox]').checked"));
    await run("modal('input[type=checkbox]').click();modal('[data-rule-category=Custom] summary').click()");
    await until("!!qaTools.modal('[data-rule-pick=qa_list]')", 'Expand exact DNS choices', 5000);
    await run("modal('[data-rule-pick=qa_list]').click()");
    await save();
    await until("qaTools.area()?.value === 'keep.example\\n2001:db8::1\\n=dns.example\\n'", 'Exact domain appended last', 10000);
    assert.deepEqual(JSON.parse(writes[4].arguments), {id:'qa_list',address:'=dns.example',clear:false});
    const checkSettings = () => run(`
      const open = () => proxies.querySelector('[data-catalog-chain=qa_list] .kedrtm-rule-settings').click();
      const action = text => Array.from(modal('.kedrtm-form-actions').querySelectorAll('button'))
          .find(button => button.textContent === text).click();
      open();
      const form = modal('.kedrtm-rule-options'), dns = modal('[data-dns=type]');
      const fits = () => form.scrollWidth <= form.clientWidth && [...form.querySelectorAll('input,select,summary')]
          .filter(node => node.offsetWidth).every(node => {
            const rect = node.getBoundingClientRect(), box = form.getBoundingClientRect();
            return rect.left >= box.left - 1 && rect.right <= box.right + 1;
          });
      if (form.querySelector('.kedrtm-route-details') || !modal('[name=quic_mode]') ||
          modal('[data-dns=server]').offsetWidth || !fits()) return false;
      dns.value = 'https';
      dns.dispatchEvent(new Event('change'));
      modal('[data-dns=server]').value = 'dns.example';
      modal('.kedrtm-device-exceptions summary').click();
      if (!modal('[data-ip]').checked) modal('[data-ip]').click();
      if (!modal('[data-dns=path]').offsetWidth || modal('.kedrtm-exception-count').textContent !== '1' || !fits()) return false;
      const ip = modal('.kedrtm-device-choices small');
      if (ip.offsetHeight > parseFloat(getComputedStyle(ip).lineHeight) + 1) return false;
      action('Готово');
      open();
      const kept = modal('[data-dns=server]').value === 'dns.example' && modal('[data-ip]').checked;
      action('Отмена');
      return kept;
    `);
    assert.ok(await checkSettings(), 'Desktop rule settings');
    await viewport(320,640);
    try {
      await run("proxies.tabActions.querySelector('[data-reset-routes]').click()");
      assert.ok(await checkSettings(), 'Mobile rule settings');
    } finally {
      await viewport(1440,1000);
    }
    return {lines, favicon:icons.map(icon=>icon.target), journal:true, dns:true, draft:true, pin:true, move:true, reset:true, grouped:true, ruleSettings:true};
  } finally {
    setFixture(null);
    await evaluate('window.qaTools?.root.remove();delete window.qaTools');
  }
};
