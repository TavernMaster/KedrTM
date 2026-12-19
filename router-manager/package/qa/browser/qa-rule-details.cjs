const assert = require('node:assert/strict');

module.exports = async function checkRuleDetails({evaluate, until, setFixture}) {
  const rule = {id:'list_old', label:'Old name', collection:'Custom', custom_rule:true, details_revision:'one'};
  const model = {revision:'stable', methods:[], categories:[rule, {id:'other', label:'Other', collection:'Streaming'}]};
  const writes = [], urls = [];
  const svg = '<svg width="20" height="20" xmlns="http://www.w3.org/2000/svg"><circle cx="10" cy="10" r="10"/></svg>';
  setFixture((method, params) => {
    if (method === 'routing_read') return model;
    if (method === 'rule_read') return {id:params.id, policy_revision:model.revision, user_rules:[{domain:['example.org']}]};
    if (method === 'rule_sync_status') return {};
    if (method === 'icon_favicon') {
      urls.push(params.url);
      return {data:Buffer.from(svg).toString('base64'), mime:'image/svg+xml'};
    }
    if (method === 'rule_icon') return {data:writes.at(-1)?.icon, sha256:'png'};
    if (method === 'rule_details_save') {
      writes.push(params);
      if (params.label === 'Conflict') return {error:'policy_changed'};
      return {saved:true, rule:{id:params.id, label:params.label, collection:params.collection,
        details_revision:'two', ...(params.icon ? {icon_sha256:'png'} : {})}};
    }
  });
  const run = script => evaluate(`(() => {const {root,modal,input,submit}=qaRuleDetails; ${script}})()`);
  try {
    await evaluate(`(async () => {
      const source=performance.getEntriesByType('resource').map(e=>e.name.match(/\\/(own_catalog_v\\d+)\\.js/)?.[1]).find(Boolean);
      const catalog=await L.require('routermanager.'+source);
      const root=catalog.render(${JSON.stringify(model)}, {rule:'other'});
      const modal=selector=>document.querySelector('.modal '+selector);
      const input=(selector,value)=>{const node=modal(selector);node.value=value;node.dispatchEvent(new Event('input'))};
      const submit=()=>modal('.cbi-button-action');
      window.qaRuleDetails={root,modal,input,submit};
      document.body.append(root);
    })()`);
    assert.equal(await run('return !!root.querySelector("[data-rule-edit]")'), false);
    await run("root.selectRule('list_old')");
    await until("!!qaRuleDetails.root.querySelector('[data-user-addresses]')", 'User rule loaded');
    assert.ok(await run(`
      const draft=root.querySelector('[data-user-addresses]');
      draft.value+='draft.example';draft.dispatchEvent(new Event('input'));
      root.querySelector('[data-rule-edit]').click();
      return submit().disabled && modal('[maxlength="119"]').value==='Old name' &&
        modal('[maxlength="64"]').value==='Пользовательские' && !modal('textarea');
    `));
    await run(`input('[maxlength="119"]',' OTHER ');submit().click()`);
    assert.ok(await run("return modal('.alert-message:not([hidden])')?.textContent.includes('уже существует')"));
    assert.equal(writes.length,0);
    await run(`input('[maxlength="119"]','Conflict');submit().click()`);
    await until("qaRuleDetails.modal('.alert-message:not([hidden])')?.textContent.includes('изменились')", 'Stale edit');
    assert.ok(!('icon' in writes[0]));
    await run(`input('[maxlength="119"]','New name');input('[maxlength="64"]','Видео')`);
    for (const url of ['https://sidevisual.com/', 'https://sidevisual.com/sidevisual-favicon.svg']) {
      assert.ok(await run(`input('[data-icon-site]',${JSON.stringify(url)});modal('[data-icon-fetch]').click();return submit().disabled`));
      await until("!qaRuleDetails.submit()?.disabled && !!qaRuleDetails.modal('img')", 'Preview for '+url);
      assert.equal(urls.at(-1),url);
    }
    await run('submit().click()');
    await until("qaRuleDetails.root.querySelector('h3')?.textContent==='New name'", 'Renamed rule');
    assert.equal(writes[1].id, rule.id);
    assert.equal(writes[1].revision, 'one');
    assert.equal(writes[1].collection, 'Streaming');
    assert.equal(Buffer.from(writes[1].icon, 'base64').readUInt32BE(16), 48);
    assert.ok(await run(`
      return root.selectedRule()==='list_old' && root.hasAddressDraft('list_old') &&
        root.querySelector('[data-user-addresses]').value.includes('draft.example') &&
        !!root.querySelector('[data-rule-category="Streaming"][open] [data-rule-pick="list_old"][aria-current=true]');
    `));
    await run(`root.querySelector('[data-rule-icon]').click();modal('[data-icon-reset]').click();submit().click()`);
    await until("!document.body.classList.contains('modal-overlay-active')", 'Cleared rule icon');
    assert.equal(writes[2].revision, 'two');
    assert.equal(writes[2].icon, '');
    return {rename:true, category:true, preview:urls.length, reset:true, draft:true};
  } finally {
    setFixture(null);
    await evaluate("window.qaRuleDetails?.root.remove();delete window.qaRuleDetails");
  }
};
