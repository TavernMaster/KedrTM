module.exports = async function checkRouteRedraw({evaluate, setFixture, setJobFixture}) {
  setFixture((ids, reply) => reply(Object.fromEntries(ids.map(id => [id, {rtt_ms: 10}]))));
  const job = '1'.repeat(32);
  let saveRequests = 0;
  let distributionSaved = false;
  setJobFixture((method, args) => {
    if (method === 'job_submit' && args.revision === 'qa') {
      saveRequests++;
      const {operations} = JSON.parse(args.arguments);
      distributionSaved = operations.some(edit => edit.catalog === 'qa_redraw_rule_0'
        && edit.balance_mode === 'distribution' && edit.kill_switch);
      return new Promise(resolve => setTimeout(() => resolve({job}), 650));
    }
    if (method === 'job_status' && args.job === job)
      return {phase:'rejected', reason:'policy_changed'};
  });
  try {
    const report = await evaluate(`(async () => {
      const url = performance.getEntriesByType('resource').map(e => e.name)
        .find(name => /\\/routermanager\\/methods_v\\d+\\.js(?:\\?|$)/.test(name));
      const page = await L.require('routermanager.' + url.match(/(methods_v\\d+)\\.js/)[1]);
      const ruleCount = 192, serverCount = 256, last = ruleCount - 1;
      const feed = {id:'qa_batch_redraw_feed', label:'QA subscription', kind:'vless_subscription',
        enabled:true, subscription:{servers:Array.from({length:serverCount}, (_, i) => ({
          id:'s'+i, label:'Server '+i, enabled:true, server:'127.0.0.1', port:4400+i, transport:'tcp'
        }))}};
      const plain = {id:'qa_batch_redraw_plain', label:'QA proxy', kind:'socks', enabled:true};
      const other = {...plain, id:'qa_batch_redraw_other', label:'Other proxy'};
      const single = {...feed, id:'qa_batch_redraw_single', label:'Single server',
        subscription:{servers:[feed.subscription.servers[0], {...feed.subscription.servers[1],enabled:false}]}};
      const methods = [feed, plain, other, single];
      const categories = Array.from({length:ruleCount}, (_, i) => {
        const method = i === 0 || i === last ? feed.id : i === 2 ? single.id : plain.id;
        const route = {explicit:true, method, failover:[method], kill_switch:false};
        const pair = {...route, failover:[plain.id, other.id]};
        const tcp = i === 3 ? pair : route;
        const udp = i === 4 ? {...route,method:other.id,failover:[other.id]} : tcp;
        return {id:'qa_redraw_rule_'+i, label:'QA rule '+i, tcp, udp};
      });
      const orderKey = 'kedrtm-distribution-order';
      const savedOrder = localStorage.getItem(orderKey);
      const progressChanges = [];
      const root = page.render({policy:{methods, revision:'qa'}, routing:{methods, categories, revision:'qa'},
        onSaveProgress: visible => progressChanges.push(visible)});
      root.append(root.tabActions);
      document.body.append(root);
      try {
        const cards = () => [...root.querySelectorAll('[data-catalog-chain]')];
        const card = i => root.querySelector('[data-catalog-chain=qa_redraw_rule_'+i+']');
        const proxy = () => root.querySelector('[data-method-id=qa_batch_redraw_feed]');
        const details = node => node.querySelector('details[data-subscription]');
        const balance = () => card(0).querySelector('[data-rule-balance]');
        const kill = () => card(0).querySelector('input[aria-label=KillSwitch]');
        const old = cards();
        const oldProxy = proxy();
        const open = [details(oldProxy), details(card(0)), details(card(last))];
        await Promise.all(open.map(node => new Promise(resolve => {
          node.addEventListener('toggle', resolve, {once:true});
          node.open = true;
        })));
        const retainedServer = node => node.querySelector('[data-subscription-server=s'+(serverCount-1)+']');
        async function waitForServers(node) {
          const until = performance.now() + 4000;
          while (!retainedServer(node)) {
            if (performance.now() > until) throw Error('Expanded subscription did not render every server');
            await new Promise(requestAnimationFrame);
          }
        }
        await Promise.all(open.map(waitForServers));
        const proxyServer = retainedServer(open[0]);
        const editedServer = retainedServer(open[1]);
        const ruleServer = retainedServer(open[2]);
        const select = balance();
        const choices = [1,2,4].every(i => !card(i).querySelector('[data-rule-balance]'))
          && card(3).querySelector('[data-rule-balance]')?.value === 'auto'
          && select.getAttribute('aria-label') === 'Выбор прокси'
          && [...select.options].map(option => option.value + '=' + option.text).join('|') ===
            'auto=Авто|priority=По приоритету|distribution=По нагрузке';
        select.focus();
        const started = performance.now();
        select.value = 'priority';
        select.dispatchEvent(new Event('change', {bubbles:true}));
        root.getBoundingClientRect();
        const taskMs = Math.round((performance.now() - started) * 100) / 100;
        const current = cards();
        const total = current.length;
        const retained = current.filter((row, i) => row === old[i]).length;
        const controls = choices && balance().value === 'priority' && document.activeElement === balance()
          && [...proxy().querySelectorAll('[data-method-action]')].every(button => button.disabled);
        const editedSubscription = details(card(0));
        const ownRowsAtReturn = editedSubscription.querySelectorAll('[data-subscription-server]').length;
        const ownCardRetained = card(0) === old[0];
        const ownSubscriptionRetained = editedSubscription === open[1] && editedSubscription.open
          && retainedServer(editedSubscription) === editedServer;
        await waitForServers(editedSubscription);
        const subscriptionReadyMs = Math.round((performance.now() - started) * 100) / 100;
        const subscriptions = proxy() === oldProxy && details(proxy()) === open[0] && open[0].open
          && retainedServer(open[0]) === proxyServer && details(card(last)) === open[2] && open[2].open
          && retainedServer(open[2]) === ruleServer && details(card(0)).open;
        kill().focus();
        kill().click();
        const killFocus = kill().checked && balance().value === 'priority' && document.activeElement === kill();
        const killSubscriptionRetained = card(0) === old[0] && details(card(0)) === editedSubscription
          && retainedServer(editedSubscription) === editedServer;
        root.querySelector('[data-reset-routes]').click();
        const reset = balance().value === 'auto' && !kill().checked
          && proxy() === oldProxy && details(card(last)) === open[2]
          && details(card(0)).open
          && [...proxy().querySelectorAll('[data-method-action]')].every(button => !button.disabled);
        const resetSubscriptionRetained = card(0) === old[0] && details(card(0)) === editedSubscription
          && retainedServer(editedSubscription) === editedServer;
        balance().value = 'distribution';
        balance().dispatchEvent(new Event('change', {bubbles:true}));
        kill().click();
        card(0).querySelector('[data-rule-proxy-enabled]').click();
        const paused = details(card(0));
        await waitForServers(paused);
        const pauseUpdatesServers = paused !== editedSubscription && paused.open && kill().checked
          && !balance()
          && retainedServer(paused).querySelector('[data-proxy-status]').dataset.tone === 'disabled';
        root.querySelector('[data-reset-routes]').click();
        const resumed = details(card(0));
        await waitForServers(resumed);
        const resumeUpdatesServers = balance()?.value === 'auto' && resumed !== paused && resumed.open
          && retainedServer(resumed).querySelector('[data-proxy-status]').dataset.tone !== 'disabled';
        const orderBeforeDrag = cards().map(node => node.dataset.catalogChain);
        const orderMatches = expected => cards().map(node => node.dataset.catalogChain).join() === expected.join();
        function previewRule(source, target) {
          const handle = source.querySelector('.kedrtm-drag-rule');
          const board = source.parentElement;
          const dataTransfer = new DataTransfer();
          const at = node => {
            const box = node.getBoundingClientRect();
            return {clientX: box.left + box.width / 2, clientY: box.top + box.height / 2};
          };
          const event = {...at(target), bubbles:true, cancelable:true, dataTransfer};
          handle.dispatchEvent(new DragEvent('dragstart', {...event, ...at(handle)}));
          board.dispatchEvent(new DragEvent('dragover', event));
          if (!source.style.order || !board.classList.contains('kedrtm-rule-drag-active'))
            throw Error('Rule drag preview did not start');
          return {
            drop: () => board.dispatchEvent(new DragEvent('drop', event)),
            end: () => handle.dispatchEvent(new DragEvent('dragend', event))
          };
        }
        const ordered = cards();
        const source = card(0);
        const target = ordered.find(node => node !== source);
        const cancel = previewRule(source, target);
        const cancelStarted = performance.now();
        cancel.end();
        root.getBoundingClientRect();
        const cancelLayoutMs = Math.round((performance.now() - cancelStarted) * 100) / 100;
        const cancelReusedCards = cards().filter((node, i) => node === ordered[i]).length;
        const cancelClean = orderMatches(orderBeforeDrag) && cards().every(node => !node.style.order)
          && !root.querySelector('.kedrtm-rule-drag-active');
        const cancelKeepsSubscription = details(card(0)) === resumed &&
          retainedServer(resumed) && resumed.open;
        const interrupted = previewRule(card(0), target.isConnected ? target : cards().find(node => node !== card(0)));
        const preserved = card(last);
        const openBeforeFilter = details(preserved);
        const filter = root.querySelector('[data-distribution-filter]');
        filter.focus();
        const filterStarted = performance.now();
        filter.value = feed.id;
        filter.dispatchEvent(new Event('change', {bubbles:true}));
        root.getBoundingClientRect();
        const filterMs = Math.round((performance.now() - filterStarted) * 100) / 100;
        const filterClearedPreview = cards().every(node => !node.style.order && !node.getAnimations().length)
          && !root.querySelector('.kedrtm-rule-drag-active');
        interrupted.end();
        const proxyFilter = cards().length === 2 && card(last) === preserved &&
          details(card(last)) === openBeforeFilter && openBeforeFilter.open && document.activeElement === filter;
        const search = root.querySelector('[data-distribution-search]');
        search.focus();
        const searchStarted = performance.now();
        search.value = 'QA rule '+last;
        search.dispatchEvent(new Event('input', {bubbles:true}));
        root.getBoundingClientRect();
        const searchMs = Math.round((performance.now() - searchStarted) * 100) / 100;
        const searchFilter = cards().length === 1 && card(last) === preserved &&
          details(card(last)) === openBeforeFilter && openBeforeFilter.open && document.activeElement === search;
        preserved.querySelector('[data-proxy-id] [data-method-action=detach]').click();
        const filterTracksDraft = cards().length === 0 && !!root.querySelector('.kedrtm-distribution-empty');
        root.querySelector('[data-reset-routes]').click();
        const filterTracksReset = cards().length === 1 && !!card(last);
        search.value = '';
        search.dispatchEvent(new Event('input', {bubbles:true}));
        const [from, to] = cards();
        const orderedIds = [from.dataset.catalogChain, to.dataset.catalogChain];
        const commit = previewRule(from, to);
        commit.drop();
        commit.end();
        const filteredDrop = cards()[0] === to && cards()[1] === from &&
          cards().every(node => !node.style.order && !node.getAnimations().length);
        const expectedOrder = orderBeforeDrag.map(id =>
          id === orderedIds[0] ? orderedIds[1] : id === orderedIds[1] ? orderedIds[0] : id);
        filter.value = '';
        filter.dispatchEvent(new Event('change', {bubbles:true}));
        const dropKeepsHiddenRules = orderMatches(expectedOrder);
        const saveCards = cards();
        const saveSubscription = details(card(0));
        if (!saveSubscription.open) saveSubscription.open = true;
        await waitForServers(saveSubscription);
        const saveServer = retainedServer(saveSubscription);
        balance().value = 'distribution';
        balance().dispatchEvent(new Event('change', {bubbles:true}));
        kill().click();
        const save = root.querySelector('[data-save-routes]');
        const dialog = () => document.querySelector('dialog.kedrtm-operation:modal');
        const viewportWidth = document.documentElement.clientWidth;
        const pageWidth = document.documentElement.getBoundingClientRect().width;
        const ruleBefore = card(0).getBoundingClientRect();
        const showModal = HTMLDialogElement.prototype.showModal;
        let modalOpenMs = 0;
        HTMLDialogElement.prototype.showModal = function() {
          const started = performance.now();
          try { return showModal.call(this); }
          finally { modalOpenMs = Math.round((performance.now() - started) * 100) / 100; }
        };
        const savingStarted = performance.now();
        try { save.click(); }
        finally { HTMLDialogElement.prototype.showModal = showModal; }
        const saveHandlerMs = Math.round((performance.now() - savingStarted) * 100) / 100;
        const indicator = () => root.querySelector('[data-routing-save-progress]:not([hidden])');
        const saveImmediate = !!indicator()?.querySelector('progress:indeterminate') && !dialog() && save.disabled;
        save.click();
        await Promise.resolve();
        root.getBoundingClientRect();
        const saveLayoutMs = Math.round((performance.now() - savingStarted) * 100) / 100;
        const saveVisible = !!indicator()?.getClientRects().length;
        const saveViewportShift = document.documentElement.clientWidth - viewportWidth;
        const savePageWidthShift = document.documentElement.getBoundingClientRect().width - pageWidth;
        const ruleWhileSaving = card(0).getBoundingClientRect();
        const saveWidthShift = ruleWhileSaving.width - ruleBefore.width;
        const saveLeftShift = ruleWhileSaving.left - ruleBefore.left;
        const pageScrollAvailable = getComputedStyle(document.documentElement).overflowY !== 'hidden';
        const saveCardsRetained = cards().filter((node, i) => node === saveCards[i]).length;
        const saveSubscriptionRetained = details(card(0)) === saveSubscription && saveSubscription.open &&
          retainedServer(saveSubscription) === saveServer;
        const saveLocked = !!card(0).closest('[inert]') && !!proxy().closest('[inert]') &&
          progressChanges.join() === 'true';
        const close = () => [...(dialog()?.querySelectorAll('button') || [])]
          .find(button => button.textContent === 'Закрыть');
        const deadline = performance.now() + 5000;
        while (!close() && performance.now() < deadline) await new Promise(requestAnimationFrame);
        const rejected = !!close() && !indicator() && getComputedStyle(document.documentElement).overflowY === 'hidden';
        close()?.click();
        await Promise.resolve();
        const rejectionRetained = rejected && cards().length === ruleCount &&
          cards().every((node, i) => node === saveCards[i]) &&
          details(card(0)) === saveSubscription && retainedServer(saveSubscription) === saveServer;
        const rejectionUnlocked = rejected && kill().checked && balance().value === 'distribution' &&
          !balance().disabled && !kill().disabled &&
          !card(0).closest('[inert]') && !proxy().closest('[inert]') && !save.disabled &&
          progressChanges.join() === 'true,false';
        const ruleAfter = card(0).getBoundingClientRect();
        const saveGeometryStable = Math.abs(savePageWidthShift) < 0.5 &&
          Math.abs(document.documentElement.getBoundingClientRect().width - pageWidth) < 0.5 &&
          Math.abs(saveWidthShift) < 0.5 && Math.abs(saveLeftShift) < 0.5 &&
          Math.abs(ruleAfter.width - ruleBefore.width) < 0.5 && Math.abs(ruleAfter.left - ruleBefore.left) < 0.5;
        return {total, retained, controls, subscriptions, ownCardRetained, ownSubscriptionRetained, killSubscriptionRetained,
          resetSubscriptionRetained, pauseUpdatesServers, resumeUpdatesServers, killFocus, reset, proxyFilter,
          searchFilter, filterTracksDraft, filterTracksReset, taskMs, subscriptionReadyMs, ownRowsAtReturn, filterMs, searchMs,
          cancelLayoutMs, cancelReusedCards, cancelClean, cancelKeepsSubscription,
          filterClearedPreview, filteredDrop, dropKeepsHiddenRules,
          saveImmediate, saveVisible, saveHandlerMs, modalOpenMs, saveLayoutMs, saveViewportShift,
          savePageWidthShift, saveWidthShift, saveLeftShift, saveGeometryStable, pageScrollAvailable,
          saveCardsRetained, saveSubscriptionRetained, saveLocked,
          rejectionRetained, rejectionUnlocked};
      } finally {
        root.remove();
        if (savedOrder === null) localStorage.removeItem(orderKey);
        else localStorage.setItem(orderKey, savedOrder);
      }
    })()`);
    return {...report, saveRequests, distributionSaved};
  } finally {
    setFixture(null);
    setJobFixture(null);
  }
};

module.exports.passed = ({total, retained, controls, subscriptions, ownCardRetained, ownSubscriptionRetained,
  killSubscriptionRetained, resetSubscriptionRetained, pauseUpdatesServers, resumeUpdatesServers,
  killFocus, reset, proxyFilter, searchFilter, filterTracksDraft, filterTracksReset, ownRowsAtReturn,
  cancelReusedCards, cancelClean, cancelKeepsSubscription, filterClearedPreview, filteredDrop, dropKeepsHiddenRules,
  saveImmediate, saveVisible, saveCardsRetained, saveSubscriptionRetained, saveLocked, rejectionRetained, rejectionUnlocked,
  saveGeometryStable, pageScrollAvailable, saveRequests, distributionSaved}) =>
  total === 192 && retained === 192 && ownRowsAtReturn === 256 && controls && subscriptions &&
  ownCardRetained && ownSubscriptionRetained && killSubscriptionRetained && resetSubscriptionRetained && pauseUpdatesServers &&
  resumeUpdatesServers && killFocus && reset && proxyFilter && searchFilter && filterTracksDraft && filterTracksReset &&
  cancelReusedCards === 192 && cancelClean && cancelKeepsSubscription && filterClearedPreview && filteredDrop && dropKeepsHiddenRules &&
  saveImmediate && saveVisible && saveCardsRetained === 192 && saveSubscriptionRetained && saveLocked && rejectionRetained &&
  rejectionUnlocked && saveGeometryStable && pageScrollAvailable && saveRequests === 1 && distributionSaved;

module.exports.navigation = async function checkSaveNavigation({evaluate, until, open, setJobFixture}) {
  const revision = '2'.repeat(64), job = '2'.repeat(32);
  const proxy = {id:'qa_inline_proxy', label:'QA inline proxy', kind:'socks', enabled:true};
  const route = {explicit:true, method:proxy.id, failover:[proxy.id], kill_switch:false};
  const category = {id:'qa_inline_rule', label:'QA inline rule', tcp:route, udp:route};
  setJobFixture((method, args) => {
    if (method === 'methods_read')
      return {policy:{methods:[proxy], revision}, routing:{methods:[proxy], categories:[category], revision}};
    if (method === 'job_submit' && args.revision === revision)
      return new Promise(resolve => setTimeout(() => resolve({job}), 650));
    if (method === 'job_status' && args.job === job)
      return {phase:'rejected', reason:'policy_changed'};
  });
  try {
    await open();
    await until("!!document.querySelector('[data-rule-kill=qa_inline_rule]')", 'Rule save navigation fixture');
    const settings = "[...document.querySelectorAll('.kedrtm-tab')].find(item => item.textContent === 'Настройки')";
    const controls = await evaluate(`(() => {
      document.querySelector('[data-rule-kill=qa_inline_rule]').click();
      document.querySelector('[data-save-routes]').click();
      const tab = ${settings};
      tab.click();
      return {
        indicator: !!document.querySelector('.kedrtm-tabs [data-routing-save-progress]:not([hidden])')?.getClientRects().length,
        tabsLocked: tab.closest('[role=tablist]').inert && tab.getAttribute('aria-selected') === 'false',
        headerLocked: document.querySelector('.kedrtm-header-actions').inert
      };
    })()`);
    const close = "[...document.querySelectorAll('dialog.kedrtm-operation:modal button')].find(button => button.textContent === 'Закрыть')";
    await until(`!!(${close})`, 'Rule save rejected from the toolbar');
    const restored = await evaluate(`(() => {
      (${close}).click();
      const tab = ${settings};
      const unlocked = !tab.closest('[role=tablist]').inert && !document.querySelector('.kedrtm-header-actions').inert;
      tab.click();
      return unlocked && tab.getAttribute('aria-selected') === 'true';
    })()`);
    if (!Object.values(controls).every(Boolean) || !restored)
      throw Error('Rule save navigation: ' + JSON.stringify({controls, restored}));
    return {...controls, restored};
  } finally { setJobFixture(null); }
};
