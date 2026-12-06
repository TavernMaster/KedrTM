module.exports = async function checkRuleInitialization({evaluate, until, wait, setFixture}) {
  const initialization = [], submissions = [];
  const job = 'qa-rule-creation';
  const canceled = 'QA canceled first rule';
  const current = 'QA current first rule';
  setFixture((method, params) => {
    if (method === 'initialize') return new Promise(resolve => initialization.push(resolve));
    if (method === 'job_submit' && params?.action === 'rule_create') {
      submissions.push(params);
      return {job};
    }
    if (method === 'job_status' && params?.job === job) return {phase:'ready', running:false};
  });
  const received = async (rows, count, label) => {
    for (let i = 0; i < 100 && rows.length < count; i++) await wait(50);
    if (rows.length !== count) throw Error('Rule initialization: ' + label + ' received ' + rows.length);
  };
  const fill = title => evaluate(`(() => {
    const {open, name, submit} = window.qaRuleInitialization;
    open();
    name().value = ${JSON.stringify(title)};
    submit().click();
    submit().click();
    return true;
  })()`);
  try {
    await evaluate(`(async () => {
      const installed = performance.getEntriesByType('resource').map(e => e.name)
        .find(url => /\\/routermanager\\/own_catalog_v\\d+\\.js(?:\\?|$)/.test(url));
      const page = await L.require('routermanager.' + installed.match(/(own_catalog_v\\d+)\\.js/)[1]);
      const root = page.render({categories:[], methods:[], revision:''});
      document.body.append(root);
      const modal = () => document.querySelector('.modal');
      const button = title => [...modal().querySelectorAll('button')].find(button => button.textContent === title);
      const name = () => modal()?.querySelector('input[maxlength="119"]');
      window.qaRuleInitialization = {
        root, modal, name, open:root.openCreate, submit:() => button('Добавить'), cancel:() => button('Отмена')
      };
      return true;
    })()`);
    await fill(canceled);
    await received(initialization, 1, 'first request');
    const loading = await evaluate(`(() => {
      const {modal, name, submit, cancel} = window.qaRuleInitialization;
      const progress = modal().querySelector('progress[aria-label="Подготавливаем каталог правил"]');
      return {spinner: !!progress && !progress.hidden && progress.getBoundingClientRect().width > 0,
        locked: name().disabled && submit().disabled && !cancel().disabled};
    })()`);
    await evaluate(`(() => {
      const {cancel, name, open} = window.qaRuleInitialization;
      cancel().click();
      open();
      name().value = ${JSON.stringify(current)};
      return true;
    })()`);
    initialization[0]({revision:'qa-canceled'});
    if (loading.spinner) await wait(200);
    else await received(submissions, 1, 'delayed reply after cancellation');
    const keptOpen = await evaluate(`window.qaRuleInitialization.name()?.value === ${JSON.stringify(current)}
      && document.body.classList.contains('modal-overlay-active')`);
    if (!loading.spinner || !loading.locked || !keptOpen || submissions.length)
      throw Error('Rule initialization: ' + JSON.stringify({...loading, keptOpen, canceledSubmissions:submissions.length}));

    await evaluate('window.qaRuleInitialization.submit().click(); true');
    await received(initialization, 2, 'retry after cancellation');
    initialization[1]({error:'qa initialization failed'});
    await until(`(() => {
      const {modal, name, submit} = window.qaRuleInitialization;
      const feedback = modal().querySelector('.alert-message:not([hidden])');
      return !!feedback?.textContent && !name().disabled && !submit().disabled;
    })()`, 'Initialization failure recovered in the dialog');
    const cleared = await evaluate(`window.qaRuleInitialization.modal()
      .querySelector('progress[aria-label="Подготавливаем каталог правил"]').hidden`);
    await evaluate('window.qaRuleInitialization.submit().click(); true');
    await received(initialization, 3, 'retry after failure');
    initialization[2]({revision:'qa-current'});
    await received(submissions, 1, 'rule submission');
    await until("!document.querySelector('dialog.kedrtm-operation:modal')", 'Rule creation finished');
    const submitted = submissions[0].revision === 'qa-current' &&
      JSON.parse(submissions[0].arguments).label === current;
    const result = {...loading, keptOpen, cleared, submitted};
    if (!Object.values(result).every(Boolean)) throw Error('Rule initialization: ' + JSON.stringify(result));
    return result;
  } finally {
    await evaluate(`(() => {
      const fixture = window.qaRuleInitialization;
      if (fixture?.name()) fixture.cancel()?.click();
      fixture?.root.remove();
      delete window.qaRuleInitialization;
      return true;
    })()`);
    for (const resolve of initialization) resolve({error:'fixture closed'});
    setFixture(null);
  }
};
