const { randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { isDeepStrictEqual } = require('node:util');

const cases = [
  { id: 'telegram_capture_extra', kind: 'local', format: 'source' },
  { id: 'catalog_elite_dangerous', kind: 'local', format: 'binary' },
  { id: 'geoblock', kind: 'upstream', format: 'binary' }
];

module.exports = async ({ evaluate, until, remote }) => {
  const snapshotScript = readFileSync(join(__dirname, 'fixtures', 'catalog-editor.sh'), 'utf8');
  const snapshot = () => JSON.parse(remote(snapshotScript));
  const rpc = async id => evaluate(`(async()=>{
    const rpc=await L.require('rpc');
    return rpc.declare({nobatch:true,object:'luci.kedrtm',method:'catalog_read',params:['id']})(${JSON.stringify(id)});
  })()`);
  const click = (scope, label) => evaluate(`(()=>{
    const element=[...document.querySelectorAll(${JSON.stringify(scope+' button')})]
      .find(button=>button.textContent===${JSON.stringify(label)}&&!button.disabled);
    if(!element)throw Error('Required catalog button is unavailable');
    element.click();
  })()`);
  const settled = () => until(`!sessionStorage.getItem('kedrtm-policy-job')&&
    !!document.querySelector('.kedrtm-catalog-own textarea[placeholder]:not([disabled])')`, 'Catalog job', 180000);
  const applied = async previous => {
    await until(`!!document.querySelector('.modal')?.innerText.includes('Изменения проверены')`, 'Catalog preview');
    await click('.modal', 'Применить');
    await settled();
    const value=snapshot();
    if (value.job?.job===previous || value.job?.phase!=='applied' || !value.job?.structural_verified ||
        !value.core?.desired_policy_matches || !value.core?.capture_applied)
      throw Error('Catalog change was not applied by the production job');
    return value;
  };

  const baseline=snapshot();
  const run=[];
  await evaluate("document.querySelectorAll('.kedrtm-tab')[2].click()");
  await settled();
  for (const fixture of cases) {
    if (baseline.formats[fixture.id]!==fixture.format ||
        !baseline.assignments.some(row=>row.catalog===fixture.id))
      throw Error('Catalog no longer has its expected format and active assignment: '+fixture.id);
    await evaluate(`(()=>{
      const select=document.querySelector('.kedrtm-catalog-own select');
      select.value=${JSON.stringify(fixture.id)};
      select.dispatchEvent(new Event('change',{bubbles:true}));
    })()`);
    await settled();
    const original=await rpc(fixture.id);
    if (original.kind!==fixture.kind || !original.ruleset) throw Error('Catalog source did not load: '+fixture.id);
    const address='kedrtm-qa-'+randomBytes(6).toString('hex')+'.invalid';
    const contains = ruleset => ruleset?.rules.some(rule=>isDeepStrictEqual(rule,{domain:[address]}));
    let forward;
    let inverse;
    try {
      await evaluate(`(()=>{
        const root=document.querySelector('.kedrtm-catalog-own');
        const area=root.querySelector('textarea[placeholder]:not([disabled])');
        area.previousElementSibling.value='domain';
        area.value=${JSON.stringify(address)};
        area.dispatchEvent(new Event('input',{bubbles:true}));
      })()`);
      const start=snapshot().job?.job;
      await click('.kedrtm-catalog-own', 'Проверить новые адреса');
      forward=await applied(start);
      if (!contains((await rpc(fixture.id)).ruleset)) throw Error('Applied rule is missing');
    } finally {
      await settled();
      if (contains((await rpc(fixture.id)).ruleset)) {
        await until(`[...document.querySelectorAll('.kedrtm-catalog-own textarea[data-field="domain"]')]
          .some(area=>!area.readOnly&&area.value===${JSON.stringify(address)})`, 'Saved catalog row');
        const start=snapshot().job?.job;
        await evaluate(`(()=>{
          const area=[...document.querySelectorAll('.kedrtm-catalog-own textarea[data-field="domain"]')]
            .find(row=>!row.readOnly&&row.value===${JSON.stringify(address)});
          [...area.closest('section').querySelectorAll('button')]
            .find(button=>button.textContent==='Удалить условие').click();
        })()`);
        inverse=await applied(start);
      }
    }
    const restored=await rpc(fixture.id);
    if (!inverse || !isDeepStrictEqual(restored.ruleset,original.ruleset))
      throw Error('Original effective rules were not restored for '+fixture.id);
    run.push({...fixture, applied_job:forward.job.job, inverse_job:inverse.job.job, effective_rules_restored:true});
  }
  const after=snapshot();
  for (const key of ['assignments','network','methods','pids']) {
    if (!isDeepStrictEqual(after[key],baseline[key])) throw Error('Catalog acceptance changed '+key);
  }
  return {catalogs:run, assignment_and_method_settings_preserved:true, method_pids_preserved:true};
};
