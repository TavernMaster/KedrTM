module.exports = async function checkRulePicker(evaluate) {
  const result = await evaluate(`(async () => {
    const installed = performance.getEntriesByType('resource').map(e => e.name)
      .find(url => /\\/routermanager\\/methods_v\\d+\\.js(?:\\?|$)/.test(url));
    const page = await L.require('routermanager.' + installed.match(/(methods_v\\d+)\\.js/)[1]);
    const direct = {method:'direct', explicit:false};
    const category = (id, label, collection) => ({id, label, collection, tcp:direct, udp:direct});
    const categories = Array.from({length:192}, (_, i) =>
      category('qa_picker_'+i, i === 191 ? 'Picker target final' : 'Picker rule '+i, 'QA picker'));
    categories.push(category('qa_picker_other', 'Picker other', 'QA other'));
    const root = page.render({policy:{methods:[], revision:'qa'}, routing:{methods:[], categories}});
    root.append(root.tabActions);
    document.body.append(root);
    const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
    const ready = async predicate => {
      for (let i = 0; i < 120 && !predicate(); i++) await frame();
      return !!predicate();
    };
    try {
      const start = performance.now();
      root.querySelector('[data-add-rule]').click();
      const modal = document.querySelector('.modal');
      const search = modal.querySelector('[data-pick-rule-search]');
      const sections = [...modal.querySelectorAll('.kedrtm-rule-collection')];
      const initialRows = modal.querySelectorAll('[data-pick-rule]').length;
      const opened = modal.getBoundingClientRect().width > 0 && document.activeElement === search &&
        sections.length === 2 && sections.every(section => !section.open);
      const openMs = Math.round((performance.now() - start) * 100) / 100;
      if (initialRows) return {opened, initialRows, openMs};
      const [other, collection] = sections;
      const summary = collection.querySelector('summary');
      const progress = collection.querySelector('progress');
      const rows = () => collection.querySelectorAll('[data-pick-rule]');
      summary.click();
      const immediate = collection.open && progress?.getBoundingClientRect().width > 0;
      await ready(() => rows().length);
      const firstRows = rows().length;
      const first = rows()[0];
      summary.click();
      await frame();
      await frame();
      const paused = rows().length === firstRows && !other.querySelector('[data-pick-rule]');
      summary.click();
      const complete = await ready(() => rows().length === 192) && progress.hidden && rows()[0] === first;
      const filter = value => {
        search.value = value;
        search.dispatchEvent(new Event('input', {bubbles:true}));
      };
      const wideStart = performance.now();
      filter('Picker');
      const wideList = modal.querySelector('.kedrtm-rule-picker');
      wideList.getBoundingClientRect();
      const wideMs = Math.round((performance.now() - wideStart) * 100) / 100;
      const wideRows = () => wideList.querySelectorAll('[data-pick-rule]').length;
      const wideInitialRows = wideRows();
      const wideLoading = [...wideList.querySelectorAll('details')].every(details =>
        details.open && details.querySelector('progress')?.getBoundingClientRect().width > 0);
      if (wideInitialRows) return {opened, initialRows, wideInitialRows, wideMs};
      await ready(() => wideRows() > 0);
      const wideFirstRows = wideRows();
      const wideSections = [...wideList.querySelectorAll('details')];
      filter('Picker target final');
      const choice = modal.querySelector('[data-pick-rule=qa_picker_191]');
      const found = !!choice && choice.closest('details').open && modal.querySelectorAll('[data-pick-rule]').length === 1;
      choice?.click();
      const added = !!root.querySelector('[data-catalog-chain=qa_picker_191]') &&
        !document.body.classList.contains('modal-overlay-active');
      await frame();
      await frame();
      const staleRows = wideSections.reduce((sum, section) => sum + section.querySelectorAll('[data-pick-rule]').length, 0);
      return {opened, initialRows, openMs, immediate, firstRows, paused, complete,
        wideInitialRows, wideLoading, wideFirstRows, wideMs, found, added, staleRows};
    } finally {
      if (document.body.classList.contains('modal-overlay-active')) {
        [...document.querySelectorAll('.modal button')].find(button => button.textContent === 'Отмена')?.click();
      }
      root.remove();
    }
  })()`);
  const {opened, initialRows, immediate, firstRows, paused, complete,
    wideInitialRows, wideLoading, wideFirstRows, found, added, staleRows} = result;
  if (!opened || initialRows || !immediate || firstRows < 1 || firstRows > 24 || !paused || !complete ||
      wideInitialRows || !wideLoading || wideFirstRows < 1 || wideFirstRows > 24 ||
      !found || !added || staleRows !== wideFirstRows)
    throw Error('Rule picker: ' + JSON.stringify(result));
  return result;
};
