'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.method_editor_v18 as editor';
'require routermanager.own_distribution_v58 as routingPage';
'require routermanager.proxy_card_v13 as proxyCard';
'require routermanager.core_proxy_fields_v2 as coreProxy';

const read = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'read' });
const action = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_action', params: ['id', 'action', 'revision'] });
const ping = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'proxy_ping', params: ['ids'] });
const proxyOrderKey = 'kedrtm-proxy-order';

return baseclass.extend({
    load: async function() {
        const policy = await read();
        const routing = await routingPage.load();
        return {policy, routing};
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
        let submitting = false, routingLocked = false, pollTimer = null, reloadSequence = 0;
        let proxyOrder = [];
        try {
            const saved = JSON.parse(localStorage.getItem(proxyOrderKey));
            if (Array.isArray(saved)) proxyOrder = saved.filter(id => typeof id === 'string');
        } catch (_) {}
        async function reload(routeNotice) {
            const sequence = ++reloadSequence;
            const canReplace = () => sequence === reloadSequence && root.isConnected &&
                (routeNotice || (!routingLocked && !submitting && !pending.size));
            try {
                for (let attempt = 0; attempt < 4; attempt++) {
                    if (!canReplace()) return false;
                    const fresh = await page.load();
                    if (!canReplace()) return false;
                    if (!fresh.policy || fresh.policy.error) break;
                    const revision = fresh.policy.revision;
                    const committedRevision = routeNotice?.revision;
                    if (revision === fresh.routing.revision && (!committedRevision || revision === committedRevision)) {
                        root.replaceWith(page.render({...fresh, routeNotice, power, onReload, openJournal, openNewRule}));
                        onReload?.();
                        return true;
                    }
                    if (attempt < 3) await new Promise(resolve => setTimeout(resolve, 150));
                }
            } catch (_) {}
            if (!routeNotice && sequence === reloadSequence && root.isConnected)
                message.textContent = _('Не удалось обновить список. Обновите страницу.');
            return false;
        }
        const routing = routingPage.create(data.routing, {redraw: draw, reload, openJournal, openNewRule,
            onMeasurements: updateProxyMeasurements, notice: data.routeNotice,
            lock(value) { routingLocked = value; }});
        routing.bindProxyGrid(methodControls, order => {
            proxyOrder = order;
            try { localStorage.setItem(proxyOrderKey, JSON.stringify(order)); } catch (_) {}
        });
        root.tabActions = routing.actions;
        root.refresh = () => { if (!routingLocked && !submitting && !pending.size) reload(); };
        root.refreshPower = draw;
        function status(method, runtime) {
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
        async function poll() {
            pollTimer = null;
            if (!root.isConnected || !pending.size) return;
            pending.forEach((at, id) => { if (Date.now() - at > 120000) pending.delete(id); });
            if (!pending.size) { draw(); message.textContent = _('Обновите страницу, чтобы проверить итоговое состояние.'); return; }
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
                if (!pending.size)
                    message.textContent = _('Состояние методов обновлено. Доступ к сайтам проверяется отдельно.');
            } catch (error) { message.textContent = _('Не удалось обновить состояние. Команда не будет отправлена повторно.'); }
            if (pending.size) pollTimer = setTimeout(poll, 1500);
        }
        function controlMethod(method, operation) {
            if (submitting || pending.has(method.id) || power?.blocksMethodActions(operation)) return;
            async function execute() {
                ui.hideModal(); submitting = true; draw(); message.textContent = _('Отправка команды…');
                try {
                    const result = await action(method.id, operation, policy.revision);
                    if (!result || result.error) throw new Error(result && result.error || _('Команда не подтверждена.'));
                    if (result.revision) policy.revision = result.revision;
                    pending.set(method.id, Date.now());
                    message.textContent = _('Команда принята. Проверка состояния…');
                    if (!pollTimer) pollTimer = setTimeout(poll, 200);
                } catch (error) {
                    message.textContent = _('Результат команды не подтверждён. Обновите состояние перед повторной попыткой. ') + String(error.message || error);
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
            editor.open({methods: policy.methods, coreProxyKinds: policy.core_proxy_kinds, revision: policy.revision, onSaved: updated});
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
                if (method.enabled === false)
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
                routing.decorateProxyStatus(dot, proxy, unavailable.get(proxy));
            }
            for (const latency of methodControls.querySelectorAll('[data-proxy-latency]')) {
                const proxy = latency.dataset.proxyLatency;
                const sample = unavailable.has(proxy) ? null : pingValues.get(proxy);
                const value = sample?.rtt_ms;
                latency.textContent = Number.isFinite(value) ? Math.round(value) + ' ' + _('мс') :
                    sample && value === null ? _('Нет ответа') : '—';
                latency.title = unavailable.get(proxy) || (sample && value === null ?
                    _('Сервер прокси не ответил на ICMP-запрос') : _('Пинг до сервера прокси (ICMP)'));
                latency.classList.toggle('kedrtm-ping-timeout', !!sample && value === null);
            }
        }
        async function pollPing() {
            if (!root.isConnected) return;
            if (root.closest('[role=tabpanel]')?.style.display !== 'none') {
                const unavailable = unavailableMethods();
                const ids = (policy.methods || []).filter(method => !unavailable.has(method.id) &&
                    !['zapret', 'telegram_ws'].includes(method.kind)).map(method => method.id);
                for (let offset = 0; offset < ids.length && root.isConnected; offset += 8) {
                    const batch = ids.slice(offset, offset + 8);
                    try {
                        const reply = await ping(JSON.stringify(batch));
                        for (const id of batch) pingValues.set(id, reply?.proxies?.[id]);
                    } catch (_) {
                        for (const id of batch) pingValues.delete(id);
                    }
                    if (root.isConnected) updateProxyMeasurements();
                }
            }
            if (root.isConnected) setTimeout(pollPing, 15000);
        }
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
                        revision: policy.revision, running: !!runtime.running, onSaved: updated, onAction: trackAction})),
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
                const card = proxyCard.render(method.kind, {
                    name: E('span', {title: state.text}, method.label || method.id), dot, detail: state.detail, actions,
                    latency: E('span', {class: 'kedrtm-proxy-latency', 'data-proxy-latency': method.id})
                });
                card.dataset.methodId = method.id;
                cards.appendChild(routing.bindProxyDrag(card, method.id));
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
