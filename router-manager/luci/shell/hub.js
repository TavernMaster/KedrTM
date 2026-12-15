'use strict';
'require view';
'require rpc';
'require ui';
'require routermanager.operation_v4 as operation';
'require routermanager.methods_v144 as methods';
'require routermanager.own_catalog_v51 as ownCatalog';
'require routermanager.dns_settings_v16 as dnsSettings';
/* @kedrtm-module-import */
'require routermanager.vpn_v17 as vpn';

const readPower=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'power_status'});
const readFeatures=rpc.declare({object:'luci.kedrtm',method:'module_features'});
const setPower=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'power_set',params:['enabled']});
const readUpdate = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'update_status', params: ['refresh']});
const installUpdate = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'update_install', params: ['version', 'modules']});

function updateControl() {
    let update, installing = false, submitting = false, timer, moduleCheck;
    const writable = L.hasViewPermission();
    const message = E('span', {class: 'kedrtm-update-message', role: 'status'});
    const button = E('button', {type: 'button', class: 'btn cbi-button-action', hidden: true, click: confirm},
        _('Обновить'));
    const node = E('div', {class: 'kedrtm-update'}, [message, button]);

    function show(status) {
        const wasInstalling = installing;
        installing = status.phase === 'installing';
        update = status;
        button.hidden = !writable || installing || status.phase === 'checking' ||
            !(status.available || typeof modules !== 'undefined' && status.module_updates?.length);
        button.disabled = submitting;
        message.textContent = installing ? _('Обновление…') : '';
        if (wasInstalling && status.phase === 'complete') window.location.reload();
        if (wasInstalling && status.phase === 'failed') {
            ui.addNotification(null, E('p', {}, _('Не удалось обновить KedrTM. ') + (status.error || '')), 'error');
        }
    }

    async function refresh(checkRelease = false) {
        clearTimeout(timer);
        if (!node.isConnected) return;
        let delay = installing ? 2000 : 60000;
        try {
            const status = await readUpdate(checkRelease);
            if (!status || status.error && !status.phase) throw new Error(status?.error);
            if (!submitting) show(status);
            if (status.phase === 'checking' || installing || submitting) delay = 2000;
        } catch {
            if (!installing) button.hidden = true;
        }
        timer = setTimeout(refresh, delay);
    }

    async function launch(version, ids = []) {
        if (submitting || installing) return;
        ui.hideModal();
        submitting = button.disabled = true;
        message.textContent = _('Запускаем обновление…');
        clearTimeout(timer);
        try {
            const status = await installUpdate(version, JSON.stringify(ids));
            if (status?.phase !== 'installing') throw new Error(status?.error || '');
            show(status);
        } catch (error) {
            message.textContent = '';
            ui.addNotification(null, E('p', {}, _('Не удалось запустить обновление. ') + error.message), 'error');
        } finally {
            submitting = button.disabled = false;
            refresh();
        }
    }

    async function confirm() {
        const selected = update;
        const contents = [], actions = E('div', {class: 'kedrtm-form-actions'}, [
            E('button', {type: 'button', class: 'btn', click: ui.hideModal}, _('Отмена'))
        ]);
        if (selected.available) {
            contents.push(E('p', {}, _('KedrTM %s. При обновлении основного пакета маршрутизация может ненадолго прерваться.').format(selected.available)));
            actions.appendChild(E('button', {type: 'button', class: 'btn cbi-button-action', click: () => launch(selected.available)},
                selected.module_updates?.length ? _('Обновить KedrTM') : _('Обновить')));
        }
        const checking = _('Проверяем обновления модулей…');
        const details = selected.module_updates?.length && typeof modules !== 'undefined'
            ? E('div', {'aria-live': 'polite'}, [E('p', {}, checking), E('progress', {'aria-label': checking})]) : null;
        if (details) contents.push(details);
        ui.showModal(_('Обновление'), [...contents, actions]);
        if (!details) return;
        try {
            moduleCheck ??= modules.load().finally(() => { moduleCheck = undefined; });
            const data = await moduleCheck;
            if (!details.isConnected) return;
            if (data.error) throw new Error(data.error);
            const available = data.modules.filter(row => selected.module_updates.includes(row.id) && row.release_upgrade);
            if (!available.length) {
                details.textContent = _('Нет доступных обновлений модулей.');
                return;
            }
            details.replaceChildren(E('p', {}, _('Обновления модулей')),
                E('ul', {}, available.map(row => E('li', {}, modules.name(row.id) + ' · ' + row.release_upgrade.version +
                    (row.in_use ? ' · ' + _('используется') : '')))));
            if (available.some(row => row.in_use))
                details.appendChild(E('p', {}, _('KedrTM автоматически остановит и запустит службы, которые используют обновляемые модули.')));
            actions.appendChild(E('button', {type: 'button', class: 'btn cbi-button-action',
                click: () => launch(selected.module_version, available.map(row => row.id))}, _('Обновить модули')));
        } catch (error) {
            if (details.isConnected) details.textContent = _('Не удалось проверить модули. ') + error.message;
        }
    }

    setTimeout(() => refresh(true), 0);
    return node;
}

function installModalClose(root) {
    const dialog = document.querySelector('#modal_overlay > .modal');
    if (!dialog) return;

    function dismissButton() {
        return dialog.querySelector('[data-kedrtm-dismiss]') ||
            [...dialog.querySelectorAll('button')].find(button => !button.closest('[hidden]') &&
                [_('Отмена'), _('Закрыть'), _('Cancel'), _('Close')].includes(button.textContent.trim()));
    }
    function unavailable() {
        return !!dismissButton()?.disabled || !!dialog.querySelector('[data-benchmark=close]:disabled');
    }
    const observer = new MutationObserver(() => {
        if (!root.isConnected) { observer.disconnect(); return; }
        const title = dialog.querySelector(':scope > h4');
        if (!title) return;
        let cross = title.querySelector('.kedrtm-modal-close');
        if (!cross) {
            const label = _('Закрыть окно');
            cross = E('button', {type: 'button', class: 'btn kedrtm-modal-close', title: label, 'aria-label': label,
                click: function() {
                    if (unavailable()) return;
                    const dismiss = dismissButton();
                    if (dismiss) dismiss.click();
                    else ui.hideModal();
                }});
            title.classList.add('kedrtm-dialog-title');
            title.appendChild(cross);
        }
        const disabled = unavailable();
        if (cross.disabled !== disabled) cross.disabled = disabled;
    });
    observer.observe(dialog, {childList: true, subtree: true, attributes: true, attributeFilter: ['disabled', 'hidden']});
}

function powerControl(initial, onSettled, onChange) {
    const message = E('p', {'class':'kedrtm-power-message', 'role':'status'});
    const toggle = E('button', {'type':'button', 'class':'kedrtm-power-switch', 'role':'switch',
        'aria-label':_('KedrTM'), 'aria-checked':'false', 'click':() => confirm(!value?.enabled)}, [
        E('span', {'class':'kedrtm-power-track', 'aria-hidden':'true'})
    ]);
    const wrapper = E('div', {'class':'kedrtm-power'}, [toggle, message]);
    let value, timer, progress;
    function showProgress(enabled) {
        const title = enabled ? _('Включение KedrTM') : _('Выключение KedrTM');
        progress ??= operation.begin(title, enabled ? _('Запускаем ядро и восстанавливаем маршрутизацию…') :
            _('Останавливаем ядро и восстанавливаем прямое подключение…'));
    }
    function endProgress() { progress?.end(); progress = null; }
    const canChange = () => !!value?.available && !toggle.disabled;
    const controller = {
        node: wrapper,
        blocksMethodActions: operation => !!value?.available &&
            (toggle.disabled || (!value.enabled && operation !== 'stop'))
    };

    function refresh() {
        return readPower().then(update).catch(function() {
            endProgress();
            toggle.disabled = true;
            onChange();
            message.replaceChildren(_('Не удалось проверить состояние. '),
                E('button', {'type':'button', 'class':'kedrtm-power-link', 'click':refresh}, _('Повторить')));
        });
    }
    function update(reply) {
        if (!reply || typeof reply.available !== 'boolean') throw new Error('Invalid power status');
        clearTimeout(timer);
        const previous = value;
        value = reply;
        const busy = reply.phase === 'enabling' || reply.phase === 'disabling';
        const failed = reply.phase === 'error';
        wrapper.hidden = !reply.available;
        toggle.disabled = busy || failed;
        toggle.setAttribute('aria-checked', String(reply.enabled || reply.phase === 'disabling'));
        toggle.title = reply.phase === 'enabling' ? _('Включается…') :
            reply.phase === 'disabling' ? _('Выключается…') :
            failed || reply.phase === 'degraded' ? _('Сбой') : reply.enabled ? _('Включён') : _('Выключен');
        message.replaceChildren();
        if (failed) {
            message.appendChild(E('button', {'type':'button', 'class':'kedrtm-power-link', 'click':function() {
                change(false);
            }}, _('Восстановить прямое подключение')));
        } else if (reply.error === 'enable_failed') {
            message.textContent = _('Запуск не удался. Трафик идёт напрямую.');
        } else if (reply.error === 'interrupted') {
            message.textContent = _('После прерывания восстановлено прямое подключение.');
        }
        if (busy) {
            showProgress(reply.phase === 'enabling');
            timer = setTimeout(function() { if (wrapper.isConnected) refresh(); else endProgress(); }, 1000);
        } else {
            endProgress();
            if (previous && (previous.enabled !== reply.enabled || ['enabling','disabling'].includes(previous.phase))) onSettled();
        }
        onChange();
    }
    function change(enabled) {
        showProgress(enabled);
        toggle.disabled = true;
        onChange();
        return setPower(enabled).then(function(reply) {
            if (reply && reply.error === 'operation_busy')
                return refresh().then(function() { message.textContent = _('Дождитесь завершения текущей операции.'); });
            return update(reply);
        }).catch(function() {
            return refresh().then(function() {
                if (value && !toggle.disabled) message.textContent = _('Действие не удалось выполнить.');
            });
        });
    }
    function confirm(enabled) {
        if (!canChange() || enabled === value.enabled) return;
        ui.showModal(enabled ? _('Включить KedrTM?') : _('Выключить KedrTM?'), [
            E('p', {}, enabled ? _('Будут восстановлены методы обхода, маршрутизация и DNS KedrTM.') :
                _('Все методы обхода остановятся. Трафик всех правил пойдёт напрямую через OpenWrt с DNS из настроек интерфейсов.')),
            E('p', {}, _('Текущие интернет-соединения могут переподключиться.')),
            E('div', {'class':'right'}, [
                E('button', {'class':'btn', 'type':'button', 'click':ui.hideModal}, _('Отмена')), ' ',
                E('button', {'class':'btn cbi-button-action', 'type':'button', 'click':function() {
                    ui.hideModal();
                    change(enabled);
                }}, enabled ? _('Включить') : _('Выключить'))
            ])
        ]);
    }
    toggle.disabled = true;
    if (initial) update(initial);
    else {
        message.appendChild(E('button', {'type':'button', 'class':'kedrtm-power-link', 'click':refresh},
            _('Проверить состояние')));
    }
    return controller;
}

return view.extend({
    load: function(){
        return Promise.all([readPower().catch(() => null), readFeatures().catch(() => ({}))])
            .then(([power, features]) => ({power: typeof power?.available === 'boolean' ? power : null, features}));
    },
    render: function(data) {
        document.body.classList.add('kedrtm-page');
        const href = typeof L.resource === 'function' ? L.resource('routermanager/kedrtm_v95.css')
            : '/luci-static/resources/routermanager/kedrtm_v95.css';
        const style=document.querySelector('link[data-kedrtm-style]');
        if (!style) {
            document.head.appendChild(E('link', { rel: 'stylesheet', href: href, 'data-kedrtm-style': 'true' }));
        } else if(style.getAttribute('href')!==href)style.setAttribute('href',href);
        const tabs = [
            { id: 'methods', slug: 'proxies', label: _('Прокси'), page: methods },
            { id: 'catalog', slug: 'rules', label: _('Правила'), page: ownCatalog },
            /* @kedrtm-module-tab */
            { id: 'vpn', label: 'XRay-Server', page: vpn, module: 'vpn' },
            { id: 'dns', slug: 'settings', label: _('Настройки'), page: dnsSettings },
            { id: 'connections', slug: 'journal', label: _('Журнал'), module: 'journal',
                loadPage: () => L.require('routermanager.journal.connections_v2') }
        ];
        const bar = E('div', {class: 'kedrtm-tab-list', role: 'tablist'});
        const navigation = E('div', {class: 'kedrtm-tabs'}, bar);
        const content = E('div', { 'class': 'kedrtm-content' });
        let current, activeActions, ruleId, features = data?.features || {};
        let savingRoutes = false, addressPending = false;
        const journal = tabs.find(tab => tab.id === 'connections');
        const rules = tabs.find(tab => tab.id === 'catalog');
        const journalHash = '#kedrtm-errors?';
        const slug = tab => tab.slug || tab.id;
        function writeAddress(tab, replace = false, keepJournalHash = false) {
            const url = new URL(window.location.href);
            url.searchParams.set('tab', slug(tab));
            if (tab === rules && ruleId) url.searchParams.set('rule', ruleId);
            else url.searchParams.delete('rule');
            if (url.hash.startsWith(journalHash) && !keepJournalHash) url.hash = '';
            if (url.href === window.location.href) return;
            if (replace) history.replaceState(history.state, '', url);
            else history.pushState(history.state, '', url);
        }
        function ruleChanged(editor, replace = false) {
            if (rules.container.firstElementChild !== editor) return;
            ruleId = editor.selectedRule();
            if (current === rules) writeAddress(rules, replace);
        }
        function navigate(tab) {
            if (savingRoutes || !available(tab)) return Promise.resolve(null);
            if (tab !== current) writeAddress(tab);
            return activate(tab);
        }
        function setJournalFilter(filters) {
            journal.failureFilter = filters;
            journal.container.firstElementChild?.setFailureFilter?.(filters);
        }
        function openJournal(filters) {
            if (!available(journal)) return;
            setJournalFilter(filters);
            navigate(journal);
        }
        function restoreAddress() {
            if (savingRoutes) {
                addressPending = true;
                return;
            }
            const url = new URL(window.location.href);
            const filters = new URLSearchParams(url.hash.startsWith(journalHash) ? url.hash.slice(journalHash.length) : '');
            const catalog = filters.get('catalog'), method = filters.get('method');
            const linkedJournal = available(journal) && /^[a-z0-9_-]{1,100}$/.test(catalog || '') &&
                /^[a-z0-9_-]{1,100}$/.test(method || '');
            const legacyGeoip = url.searchParams.get('tab') === 'geoip';
            const tab = linkedJournal ? journal : legacyGeoip ? rules : tabs.find(item => available(item) &&
                slug(item) === url.searchParams.get('tab')) || tabs[0];
            if (tab === rules) ruleId = legacyGeoip ? ownCatalog.geoipId : url.searchParams.get('rule');
            if (tab === journal) setJournalFilter(linkedJournal ? {catalog, method} : null);
            writeAddress(tab, true, linkedJournal);
            activate(tab);
        }
        async function openNewRule() {
            ui.hideModal();
            const editor = await navigate(rules);
            if (current === rules) editor?.openCreate?.();
        }
        const power = powerControl(data && data.power, function() {
            tabs.forEach(function(tab) {
                if (tab.id !== 'dns' || !tab.container.firstElementChild?.pause) invalidate(tab);
            });
            if (current?.id === 'dns' && current.loaded) current.container.firstElementChild?.refresh?.();
            else if (current) activate(current);
        }, function() {
            tabs[0].container?.firstElementChild?.refreshPower?.();
        });
        const headerActions = E('div', {class: 'kedrtm-header-actions'}, [updateControl(), power.node]);
        function lockRouteNavigation(locked) {
            savingRoutes = locked;
            bar.inert = headerActions.inert = locked;
            if (!locked && addressPending) {
                addressPending = false;
                queueMicrotask(() => { if (root.isConnected) restoreAddress(); });
            }
        }
        const root = E('div', { 'class': 'kedrtm' }, [
            E('div', { 'class': 'kedrtm-header' }, [E('div', { 'class': 'kedrtm-heading' }, [
                E('h2', {}, 'KedrTM'), E('p', {}, _('Методы обхода, маршруты и контроль трафика'))]),
                headerActions]), navigation, content]);
        const luciHeader = document.querySelector('body > header');
        if (luciHeader) {
            const headerSize = new ResizeObserver(() => {
                if (!root.isConnected) { headerSize.disconnect(); return; }
                const {position, top} = getComputedStyle(luciHeader);
                const height = position === 'sticky' || position === 'fixed'
                    ? luciHeader.getBoundingClientRect().height + (parseFloat(top) || 0) : 0;
                navigation.style.setProperty('--k-luci-header-height', `${height}px`);
            });
            headerSize.observe(luciHeader);
            headerSize.observe(root);
        }
        installModalClose(root);
        function syncActions() {
            const actions = current?.container.firstElementChild?.tabActions;
            if (actions === activeActions) return;
            activeActions?.remove();
            activeActions = actions;
            if (actions) navigation.appendChild(actions);
        }
        function available(tab) {
            return !tab.module || features[tab.module] === true;
        }
        function invalidate(tab) {
            tab.loaded = false;
            tab.request = null;
        }
        function syncModules(rows) {
            const journalWasAvailable = available(journal);
            features = Object.fromEntries(rows.filter(row => row.ready).map(row => [row.id, row.enabled]));
            for (const tab of tabs.filter(tab => tab.module)) {
                tab.button.hidden = !available(tab);
                if (tab.button.hidden) {
                    tab.container.firstElementChild?.pause?.();
                    tab.container.replaceChildren();
                    invalidate(tab);
                }
            }
            if (journalWasAvailable !== available(journal)) {
                invalidate(tabs[0]);
                if (current === tabs[0]) activate(current);
            }
            if (current && !available(current)) {
                writeAddress(tabs[0], true);
                activate(tabs[0]);
            }
        }
        function syncRuleEditor(editor) {
            if (!editor?.selectRule) return;
            editor.selectRule(ruleId);
            ruleChanged(editor, true);
        }
        function activate(tab) {
            if (!available(tab)) return Promise.resolve(null);
            const changed = current !== tab;
            if (changed || !tab.loaded) current?.container.firstElementChild?.pause?.();
            current = tab;
            tabs.forEach(function(item) {
                const selected = item === tab;
                item.container.style.display = selected ? '' : 'none';
                item.button.setAttribute('aria-selected', selected ? 'true' : 'false');
                item.button.classList.toggle('cbi-button-action', selected);
            });
            if (tab.loaded) {
                if (tab === rules) syncRuleEditor(tab.container.firstElementChild);
                syncActions();
                if (changed) tab.container.firstElementChild?.refresh?.();
                return Promise.resolve(tab.container.firstElementChild);
            }
            if (tab.request) {
                syncActions();
                return tab.request;
            }
            tab.container.replaceChildren(E('p', {role: 'status'}, _('Загрузка…')),
                E('progress', {'aria-label': _('Загрузка вкладки')}));
            syncActions();
            let timer;
            const timeout = new Promise(function(resolve, reject) {
                timer = setTimeout(function() { reject(new Error(_('Время ожидания истекло'))); }, 15000);
            });
            const loading = Promise.resolve().then(async function() {
                const page = tab.page ??= await tab.loadPage();
                return {page, data: await page.load?.()};
            });
            const request = tab.request = Promise.race([loading, timeout]).then(function({page, data}) {
                if (tab.request !== request) return null;
                let rendered;
                if (tab.id === 'methods') rendered = page.render({...data, power, onReload: syncActions, onSaveProgress: lockRouteNavigation,
                    openJournal: available(journal) ? openJournal : null, openNewRule});
                else if (tab.id === 'modules') {
                    if (!data.error) syncModules(data.modules);
                    rendered = page.render(data, {
                        openMethods: () => navigate(tabs[0]),
                        openVpn: () => navigate(tabs.find(item => item.id === 'vpn')),
                        onModulesChange: syncModules
                    });
                } else if (tab === rules) rendered = page.render(data, {rule: ruleId, onRuleChange: ruleChanged,
                    onSaveProgress: lockRouteNavigation});
                else if (tab === journal) rendered = page.render(data, tab.failureFilter,
                    (cell, row) => ownCatalog.journalAction(cell, row, () => rules.container.firstElementChild));
                else rendered = page.render(data, tab.failureFilter);
                tab.container.replaceChildren(rendered);
                tab.loaded = true;
                if (current === rules && tab === rules) syncRuleEditor(rendered);
                syncActions();
                if (current === tab && rendered.pause) rendered.refresh?.();
                return rendered;
            }).catch(function(error) {
                if (tab.request !== request) return null;
                tab.loaded = false;
                tab.container.replaceChildren(E('p', { 'class': 'alert-message error' },
                    _('Не удалось загрузить вкладку: ') + String(error.message || error)),
                    E('button', { 'class': 'btn', 'type': 'button', 'click': function() { activate(tab); } }, _('Повторить')));
                syncActions();
            }).finally(function() {
                clearTimeout(timer);
                if (tab.request === request) tab.request = null;
            });
            return request;
        }
        tabs.forEach(function(tab) {
            tab.container = E('div', { 'role': 'tabpanel', 'class': 'kedrtm-pane' });
            tab.button = E('button', { 'class': 'btn kedrtm-tab', 'type': 'button', 'role': 'tab',
                'aria-selected': 'false', 'click': function() { navigate(tab); } }, tab.label);
            tab.button.hidden = !available(tab);
            tab.container.style.display = 'none';
            bar.appendChild(tab.button);
            content.appendChild(tab.container);
        });
        window.addEventListener('popstate', () => { if (root.isConnected) restoreAddress(); });
        restoreAddress();
        return root;
    },
    handleSaveApply: null, handleSave: null, handleReset: null
});
