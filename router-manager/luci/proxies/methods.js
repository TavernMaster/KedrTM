'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.operation_v2 as progressDialog';
'require routermanager.method_editor_v26 as editor';
'require routermanager.own_distribution_v80 as routingPage';
'require routermanager.proxy_card_v18 as proxyCard';
'require routermanager.rule_icons_v9 as icons';
'require routermanager.core_proxy_fields_v3 as coreProxy';

const read = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'read' });
const readSnapshot = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'methods_read' });
const action = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_action', params: ['id', 'action', 'revision'] });
const ping = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'proxy_ping', params: ['ids'] });
const proxyOrderKey = 'kedrtm-proxy-order';

return baseclass.extend({
    load: async function() {
        const snapshot = await readSnapshot();
        if (!snapshot?.policy || !snapshot.routing || snapshot.policy.revision !== snapshot.routing.revision)
            throw new Error(_('Не удалось прочитать настройки прокси и правил.'));
        return snapshot;
    },
    render: function(data) {
        const page = this;
        const root = E('div');
        if (!data || !data.policy || data.policy.error) {
            root.appendChild(E('p', { 'class': 'alert-message error' }, _('Не удалось прочитать настройки методов.')));
            return root;
        }
        let policy = data.policy;
        const power = data.power;
        const onReload = data.onReload;
        const openJournal = data.openJournal;
        const openNewRule = data.openNewRule;
        const listing = E('div');
        const methodControls = E('div', {class: 'kedrtm-proxy-grid', role: 'region', 'aria-label': _('Доступные прокси')});
        const message = E('p', {class: 'kedrtm-proxy-message', role: 'status'});
        const pending = new Map();
        const pingValues = new Map();
        let pingRunning = false;
        let submitting = false, routingLocked = false, pollTimer = null, reloadSequence = 0;
        let progress;
        let proxyOrder = [];
        try {
            const saved = JSON.parse(localStorage.getItem(proxyOrderKey));
            if (Array.isArray(saved)) proxyOrder = saved.filter(id => typeof id === 'string');
        } catch (_) {}
        async function reload(afterJob = false) {
            const sequence = ++reloadSequence;
            const canReplace = () => sequence === reloadSequence && root.isConnected &&
                (afterJob || (!routingLocked && !submitting && !pending.size));
            try {
                if (!canReplace()) return false;
                const fresh = await page.load();
                if (!canReplace()) return false;
                root.replaceWith(page.render({...fresh, power, onReload, openJournal, openNewRule}));
                onReload?.();
                return true;
            } catch (_) {}
            if (!afterJob && sequence === reloadSequence && root.isConnected)
                message.textContent = _('Не удалось обновить список. Обновите страницу.');
            return false;
        }
        const subscriptions = new Map((policy.methods || [])
            .filter(method => method.kind === 'vless_subscription').map(method => [method.id, method.subscription]));
        const routingData = {...data.routing, methods: data.routing.methods?.map(method =>
            subscriptions.has(method.id) ? {...method, subscription: subscriptions.get(method.id)} : method)};
        const routing = routingPage.create(routingData, {redraw: draw, reload, openJournal, openNewRule,
            onMeasurements: updateProxyMeasurements,
            lock(value) { routingLocked = value; }});
        routing.bindProxyGrid(methodControls, order => {
            proxyOrder = order;
            try { localStorage.setItem(proxyOrderKey, JSON.stringify(order)); } catch (_) {}
        });
        root.tabActions = routing.actions;
        root.refresh = async () => {
            if (!routingLocked && !submitting && !pending.size) return reload();
            try {
                const fresh = await read();
                if (!root.isConnected || fresh.error) return;
                policy.modules = fresh.modules;
                const blocked = new Set(fresh.methods.filter(method => method.module_disabled).map(method => method.id));
                for (const list of [policy.methods, routingData.methods]) {
                    for (const method of list || []) method.module_disabled = blocked.has(method.id);
                }
                draw();
            } catch (_) {}
        };
        root.refreshPower = draw;
        function status(method, runtime) {
            if (method.module_disabled) return {text: _('Модуль выключен'), detail: _('Модуль выключен')};
            if (coreProxy.isInline(method)) return {text: _('Профиль прокси сохранён')};
            if (method.managed || runtime.phase) {
                const phase = runtime.phase || 'stopped';
                const text = { queued: _('В очереди'), starting: _('Подключение…'), stopping: _('Остановка…'),
                    running: method.kind === 'amnezia' || method.kind === 'warp' ? _('Интерфейс поднят') : _('Процесс запущен'),
                    stopped: _('Выключен'), reconnecting: _('Переподключение…'), error: _('Не удалось выполнить операцию'),
                    interrupted: _('Операция прервана — проверьте состояние'), foreign_instance: _('Ресурс занят другим процессом') }[phase] ||
                    _('Состояние неизвестно');
                let detail = '';
                if (runtime.error && runtime.error.startsWith('warp_registration_'))
                    detail = _('Проверьте путь регистрации WARP в настройках');
                const warpErrors = {
                    warp_registration_timeout: _('Таймаут регистрации WARP; её исход может быть неизвестен'),
                    warp_registration_dns: _('Не удалось разрешить имя при регистрации WARP'),
                    warp_registration_eof: _('Соединение регистрации WARP закрыто до ответа'),
                    warp_registration_denied: _('API WARP отклонил регистрацию'),
                    warp_registration_preflight_unreachable: _('API регистрации WARP недоступен'),
                    warp_registration_outcome_unknown: _('Исход регистрации неизвестен; автоматический повтор отключён'),
                    warp_registration_rate_limited: _('API WARP ограничил частоту регистрации'),
                    warp_provider_invalid: _('Сохранённая регистрация WARP повреждена'),
                    warp_license_invalid_format: _('Неверный формат ключа WARP+'),
                    warp_license_denied: _('API WARP отклонил ключ или доступ к аккаунту'),
                    warp_license_rate_limited: _('API WARP ограничил частоту обновления ключа'),
                    warp_license_unreachable: _('API обновления ключа WARP недоступен'),
                    warp_license_failed: _('Не удалось обновить ключ WARP')
                };
                if (runtime.error && warpErrors[runtime.error]) detail = warpErrors[runtime.error];
                const preflight = (runtime.error || '').match(/^warp_registration_preflight_denied_([0-9]{3})$/);
                if (preflight) detail = _('API регистрации WARP ответил HTTP ') + preflight[1];
                const notes = [detail, runtime.settings_changed ? _('Есть неприменённые настройки') : ''].filter(Boolean);
                return {text: [text, ...notes].join(' · '),
                    detail: ['running', 'stopped'].includes(phase) ? notes.join(' · ') : [text, ...notes].join(' · ')};
            }
            return {text: _('Профиль сохранён')};
        }
        function updated() { return reload(); }
        function updateProxyIcon(proxy, sha256) {
            for (const methods of [policy.methods, routingData.methods]) {
                const method = methods?.find(item => item.id === proxy.id);
                if (method) method.icon_sha256 = sha256;
            }
            const id = CSS.escape(proxy.id);
            for (const card of root.querySelectorAll(`[data-method-id="${id}"], [data-proxy-id="${id}"]`))
                card.querySelector('.kedrtm-method-heading h4 > .kedrtm-item-icon')
                    ?.replaceWith(icons.proxy({...proxy, icon_sha256: sha256}));
        }
        async function poll() {
            pollTimer = null;
            if (!root.isConnected || !pending.size) { endProgress(); return; }
            pending.forEach((at, id) => { if (Date.now() - at > 120000) pending.delete(id); });
            if (!pending.size) { draw(); finishProgress(_('Обновите страницу, чтобы проверить итоговое состояние.'), true); return; }
            try {
                const current = await read();
                if (!current || current.error) throw new Error(_('Не удалось прочитать состояние.'));
                policy = current;
                pending.forEach(function(at, id) {
                    const runtime = (current.runtime || {})[id];
                    if (runtime && !runtime.job_running && !['queued', 'starting', 'stopping'].includes(runtime.phase)) pending.delete(id);
                    else if (Date.now() - at > 120000) pending.delete(id);
                });
                draw();
                if (!pending.size) finishProgress(_('Состояние прокси обновлено.'));
            } catch (error) {
                finishProgress(_('Не удалось обновить состояние. Команда не будет отправлена повторно.'), true);
            }
            if (pending.size) pollTimer = setTimeout(poll, 1500);
        }
        function endProgress() { progress?.end(); progress = null; }
        function finishProgress(text, error = false) {
            const handle = progress;
            progress = null;
            if (!handle) return;
            if (error) handle.choose(text, [_('Закрыть')]).finally(() => handle.end());
            else handle.finish(text);
        }
        function controlMethod(method, operation) {
            if (submitting || pending.has(method.id) || power?.blocksMethodActions(operation)) return;
            async function execute() {
                ui.hideModal(); submitting = true; draw(); message.textContent = '';
                endProgress();
                progress = progressDialog.begin(operation === 'start' ? _('Запуск прокси') : _('Перезапуск прокси'), _('Отправка команды…'));
                try {
                    const result = await action(method.id, operation, policy.revision);
                    if (!result || result.error) throw new Error(result && result.error || _('Команда не подтверждена.'));
                    if (result.revision) policy.revision = result.revision;
                    pending.set(method.id, Date.now());
                    progress?.update(_('Команда принята. Проверка состояния…'));
                    if (!pollTimer) pollTimer = setTimeout(poll, 200);
                } catch (error) {
                    progress?.update(_('Ответ не получен. Проверяем состояние прокси…'));
                    // Inspect the server after a lost response; never replay a start.
                    pending.set(method.id, Date.now());
                    if (!pollTimer) pollTimer = setTimeout(poll, 200);
                } finally { submitting = false; draw(); }
            }
            if (operation === 'start') { execute(); return; }
            ui.showModal(_('Перезапустить метод?'), [
                E('p', {}, method.label || method.id), E('p', {}, _('Соединения, использующие этот метод, могут оборваться. Остальные прокси продолжат работать.')),
                E('div', { 'class': 'kedrtm-form-actions' }, [E('button', { 'class': 'btn', type: 'button', click: ui.hideModal }, _('Отмена')),
                    E('button', { 'class': 'btn cbi-button-action', type: 'button', click: execute }, _('Продолжить'))])]);
        }
        function stopMethod(method) {
            ui.showModal(_('Остановить прокси?'), [
                E('p', {}, method.label || method.id),
                E('p', {}, _('Клиент остановится, и правила перестанут направлять через него трафик. Соединения могут переподключиться.')),
                E('div', {class: 'kedrtm-form-actions'}, [
                    E('button', {class: 'btn', type: 'button', click: ui.hideModal}, _('Отмена')),
                    E('button', {class: 'btn', type: 'button', click() {
                        ui.hideModal();
                        routing.stopMethod(method.id, policy.revision);
                    }}, _('Остановить'))
                ])
            ]);
        }
        function trackAction(id) {
            pending.set(id, Date.now());
            if (!pollTimer) pollTimer = setTimeout(poll, 200);
        }
        const addProxy = proxyCard.button('add', _('Добавить прокси'), () => {
            editor.open({methods: policy.methods, coreProxyKinds: policy.core_proxy_kinds, modules: policy.modules,
                revision: policy.revision, onSaved: updated});
        }, 'kedrtm-add-method kedrtm-add-proxy');
        const proxySection = E('section', {class: 'kedrtm-proxy-section', 'aria-labelledby': 'kedrtm-proxy-heading'}, [
            E('header', {class: 'kedrtm-section-header'}, [
                E('h3', {id: 'kedrtm-proxy-heading'}, _('Прокси')), addProxy
            ]),
            methodControls
        ]);
        function unavailableMethods() {
            const unavailable = new Map();
            for (const method of policy.methods || []) {
                if (method.module_disabled)
                    unavailable.set(method.id, _('Модуль выключен'));
                else if (method.enabled === false)
                    unavailable.set(method.id, _('Прокси выключен'));
                else if (method.managed && !coreProxy.isInline(method) && policy.runtime?.[method.id]?.running === false)
                    unavailable.set(method.id, _('Клиент прокси не запущен'));
            }
            return unavailable;
        }
        function updateProxyMeasurements() {
            const unavailable = unavailableMethods();
            for (const dot of methodControls.querySelectorAll('[data-proxy-tunnel]')) {
                const proxy = dot.dataset.proxyTunnel;
                routing.decorateProxyStatus(dot, proxy, dot.dataset.proxyDisabled === 'true' ?
                    _('Сервер выключен') : unavailable.get(proxy.split('--')[0]));
            }
            for (const latency of root.querySelectorAll('[data-proxy-latency], .kedrtm-subscription[open] [data-subscription-ping]')) {
                const node = latency.dataset.subscriptionPing;
                const proxy = node || latency.dataset.proxyLatency;
                const unavailableReason = node ? null : unavailable.get(proxy);
                const sample = unavailableReason ? null : pingValues.get(proxy);
                const value = sample?.rtt_ms;
                const text = Number.isFinite(value) ? Math.round(value) + ' ' + _('мс') :
                    sample && value === null ? _('Нет ответа') : '—';
                latency.textContent = text;
                latency.title = unavailableReason || (sample && value === null ?
                    _('Сервер прокси не ответил на ICMP-запрос') : _('Пинг до сервера прокси (ICMP)'));
                latency.classList.toggle('kedrtm-ping-timeout', !!sample && value === null);
            }
        }
        const pingVisible = () => root.isConnected && root.closest('[role=tabpanel]')?.style.display !== 'none';
        async function measurePings(includeRegular) {
            if (pingRunning || !pingVisible()) return;
            pingRunning = true;
            const unavailable = unavailableMethods();
            const regular = includeRegular ? (policy.methods || []).filter(method => !unavailable.has(method.id) &&
                !['zapret', 'telegram_ws', 'vless_subscription'].includes(method.kind)).map(method => method.id) : [];
            const measured = new Set();
            try {
                while (pingVisible()) {
                    const open = root.querySelectorAll('.kedrtm-subscription[open] [data-subscription-ping]');
                    const ids = new Set([...Array.from(open, row => row.dataset.subscriptionPing), ...regular]);
                    const batch = [...ids].filter(id => !measured.has(id)).slice(0, 8);
                    if (!batch.length) break;
                    batch.forEach(id => measured.add(id));
                    try {
                        const reply = await ping(JSON.stringify(batch));
                        for (const id of batch) pingValues.set(id, reply?.proxies?.[id]);
                    } catch (_) {
                        for (const id of batch) pingValues.delete(id);
                    }
                    if (root.isConnected) updateProxyMeasurements();
                }
            } finally {
                pingRunning = false;
            }
        }
        function pollPing() {
            if (!root.isConnected) return;
            void measurePings(true);
            setTimeout(pollPing, 15000);
        }
        root.addEventListener('toggle', event => {
            if (!event.target.matches('.kedrtm-subscription[open]')) return;
            updateProxyMeasurements();
            void measurePings(false);
        }, true);
        function draw() {
            routing.drawCatalogs?.();
            const cards = document.createDocumentFragment();
            const methods = new Map((policy.methods || []).map(method => [method.id, method]));
            for (const id of new Set([...proxyOrder, ...methods.keys()])) {
                const method = methods.get(id);
                if (!method) continue;
                const runtime = (policy.runtime || {})[method.id] || {};
                const actions = [
                    proxyCard.button('edit', _('Редактировать'), () => editor.open({method, methods: policy.methods, coreProxyKinds: policy.core_proxy_kinds,
                        revision: policy.revision, running: !!runtime.running, onSaved: updated, onAction: trackAction,
                        onIconSaved: sha256 => updateProxyIcon(method, sha256)})),
                    proxyCard.button('remove', _('Удалить'), () => editor.remove({method, revision: policy.revision,
                        onRemove: routing.removeMethod}), 'cbi-button-remove')
                ];
                if (method.managed && !coreProxy.isInline(method)) {
                    const operation = runtime.running ? 'restart' : 'start';
                    actions.unshift(proxyCard.button(operation, runtime.running ? _('Перезапустить') : _('Запустить'),
                        () => controlMethod(method, operation), operation === 'start' ? 'cbi-button-action' : ''));
                    if (runtime.running || method.enabled !== false) {
                        const stop = proxyCard.button('stop', _('Остановить прокси'),
                            () => stopMethod(method));
                        stop.dataset.methodAction = 'stop-method';
                        actions.unshift(stop);
                    }
                }
                const locked = routingLocked || submitting || pending.has(method.id) || runtime.job_running ||
                    ['queued', 'starting', 'stopping'].includes(runtime.phase);
                for (const button of actions) {
                    const operation = button.dataset.methodAction;
                    button.disabled = !!(locked ||
                        ['start', 'restart', 'stop-method'].includes(operation) &&
                        power?.blocksMethodActions(operation === 'stop-method' ? 'stop' : operation));
                }
                const state = status(method, runtime);
                const dot = E('span', {class: 'kedrtm-probe-dot', 'data-proxy-tunnel': method.id, role: 'img'});
                const subscription = method.kind === 'vless_subscription';
                const card = proxyCard.render(method, {
                    name: E('span', {title: state.text}, method.label || method.id), dot, detail: state.detail, actions,
                    children: subscription ? proxyCard.subscription(method, (server, id) => ({dot: E('span', {
                        class: 'kedrtm-probe-dot', role: 'img', 'data-proxy-tunnel': id, 'data-proxy-disabled': String(!server.enabled)
                    })})) : null,
                    latency: subscription ? null : E('span', {class: 'kedrtm-proxy-latency', 'data-proxy-latency': method.id})
                });
                card.dataset.methodId = method.id;
                if (method.module_disabled) {
                    card.dataset.moduleInactive = 'true';
                    card.inert = true;
                }
                cards.appendChild(method.module_disabled ? card : routing.bindProxyDrag(card, method.id));
            }
            addProxy.disabled = submitting || routingLocked;
            methodControls.replaceChildren(cards);
            updateProxyMeasurements();
        }
        listing.append(proxySection, routing.catalogs);
        draw(); root.append(message, routing.firstStart, listing); routing.resume();
        setTimeout(pollPing, 0);
        return root;
    }
});
