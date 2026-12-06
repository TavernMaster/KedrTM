module.exports = async function checkIconFeedback({evaluate, until, wait, setFixture}) {
  const writes = [];
  setFixture((method, params) => {
    if (method === 'icon_save' && params?.id === 'qa_icon_response') {
      return new Promise(resolve => writes.push({params, resolve}));
    }
  });
  const waitForWrite = async count => {
    for (let i = 0; i < 100 && writes.length < count; i++) await wait(50);
    if (writes.length !== count) throw Error('Icon feedback: expected ' + count + ' writes, got ' + writes.length);
  };
  try {
    const loading = await evaluate(`(async () => {
      const installed = performance.getEntriesByType('resource').map(e => e.name)
        .find(url => /\\/routermanager\\/rule_icons_v\\d+\\.js(?:\\?|$)/.test(url));
      const icons = await L.require('routermanager.' + installed.match(/(rule_icons_v\\d+)\\.js/)[1]);
      const form = icons.iconEditor('rule', {id:'qa_icon_response', label:'QA icon'}, {});
      const root = E('div', {class:'kedrtm'}, form);
      document.body.append(root);
      const save = form.querySelector('[data-icon-save]');
      const file = form.querySelector('[data-icon-file]');
      const reset = form.querySelector('[data-icon-reset]');
      const readProgress = file.closest('label').parentElement.querySelector('progress');
      const saveProgress = form.querySelector(':scope > progress');
      const visible = node => !!node && !node.hidden && node.getBoundingClientRect().width > 0;
      const saved = () => form.querySelector('.kedrtm-form-status').textContent;
      const nativeDecode = Image.prototype.decode;
      const decodes = [];
      window.qaIconFeedback = {root, form, save, saveProgress, visible, saved};
      Image.prototype.decode = function(...args) {
        if (!this.src.startsWith('blob:')) return nativeDecode.apply(this, args);
        let release;
        const complete = new Promise(resolve => { release = resolve; })
          .then(() => nativeDecode.apply(this, args));
        decodes.push({release, complete});
        return complete;
      };
      const choose = (name, valid = true) => {
        const files = new DataTransfer();
        const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>';
        files.items.add(new File([valid ? svg : 'broken image'], name, {type:'image/svg+xml'}));
        file.files = files.files;
        file.dispatchEvent(new Event('change', {bubbles:true}));
      };
      const finish = async index => {
        decodes[index].release();
        await decodes[index].complete.catch(() => {});
        await new Promise(resolve => requestAnimationFrame(resolve));
      };
      try {
        choose('first.svg');
        const loading = visible(readProgress) && save.disabled;
        if (!loading) return {loading};
        choose('second.svg');
        await finish(0);
        const replaced = visible(readProgress) && save.disabled;
        await finish(1);
        const decoded = readProgress.hidden && !save.disabled;
        choose('reset.svg');
        reset.click();
        const resetStopped = readProgress.hidden;
        await finish(2);
        choose('broken.svg', false);
        await finish(3);
        const failed = readProgress.hidden && save.disabled && !!form.querySelector('.alert-message:not([hidden])');
        choose('final.svg');
        await finish(4);
        return {loading, replaced, decoded, resetStopped, failed, ready:!save.disabled};
      } finally {
        Image.prototype.decode = nativeDecode;
        for (const decode of decodes) decode.release();
      }
    })()`);
    if (!Object.values(loading).every(Boolean)) throw Error('Icon feedback: ' + JSON.stringify(loading));
    const clickSave = () => evaluate(`(() => {
      const {form, save, saveProgress, visible} = window.qaIconFeedback;
      save.click();
      return visible(saveProgress) && save.disabled && form.firstElementChild.inert;
    })()`);
    const saving = await clickSave();
    await waitForWrite(1);
    writes[0].resolve({saved:false, error:'QA save failed'});
    await until(`window.qaIconFeedback.saved() === 'QA save failed' && !window.qaIconFeedback.save.disabled`,
      'Icon save is available after failure');
    const failedSaveCleared = await evaluate('window.qaIconFeedback.saveProgress?.hidden === true');
    const savingRetry = await clickSave();
    await waitForWrite(2);
    writes[1].resolve({saved:true, sha256:''});
    await until("window.qaIconFeedback.saved() === 'Иконка сохранена.'", 'Icon saved');
    const saved = await evaluate('window.qaIconFeedback.saveProgress?.hidden === true && window.qaIconFeedback.save.disabled');
    const sentImage = writes.every(({params}) => params.target === 'rule' && params.data.length > 0);
    const result = {...loading, saving, failedSaveCleared, savingRetry, saved, sentImage};
    if (!Object.values(result).every(Boolean)) throw Error('Icon feedback: ' + JSON.stringify(result));
    return result;
  } finally {
    setFixture(null);
    for (const write of writes) write.resolve({saved:false, error:'Fixture closed'});
    await evaluate('window.qaIconFeedback?.root.remove(); delete window.qaIconFeedback; true');
  }
};
