'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.operation_v4 as progressDialog';
'require routermanager.method_editor_v35 as editor';
'require routermanager.own_distribution_v119 as routingPage';
'require routermanager.proxy_card_v24 as proxyCard';
'require routermanager.rule_icons_v13 as icons';
'require routermanager.core_proxy_fields_v3 as coreProxy';

const read = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'read' });
const readSnapshot = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'methods_read' });
const saveOrder = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'proxy_order_save', params: ['order', 'initialize'] });
const action = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_action', params: ['id', 'action', 'revision'] });
const ping = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'proxy_ping', params: ['ids'] });
const proxyOrderKey = 'kedrtm-proxy-order';

function legacyOrder(methods) {
    try {
        const saved = JSON.parse(localStorage.getItem(proxyOrderKey));
        const ids = new Set(methods.map(method => method.id));
        if (Array.isArray(saved) && saved.some(id => ids.has(id)))
            return [...new Set([...saved.filter(id => ids.has(id)), ...ids])];
    } catch (_) {}
}

async function writeOrder(order, initialize) {
    const result = await saveOrder(JSON.stringify(order), initialize);
    if (!Array.isArray(result?.proxy_order)) throw new Error(result?.error);
    return result.proxy_order;
}

return baseclass.extend({
    load: async function() {
        const snapshot = await readSnapshot();
        if (!snapshot?.policy || !snapshot.routing || snapshot.policy.revision !== snapshot.routing.revision)
            throw new Error(_('Не удалось прочитать настройки прокси и правил.'));
        if (snapshot.proxy_order === null) {
            const previous = legacyOrder(snapshot.policy.methods);
            if (previous) snapshot.proxy_order = await writeOrder(previous, true).catch(() => previous);
        }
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
        const {onReload, onSaveProgress} = data;
        const openJournal = data.openJournal;
        const openNewRule = data.openNewRule;
        const listing = E('div');
        const methodControls = E('div', {class: 'kedrtm-proxy-grid', role: 'region', 'aria-label': _('Доступные прокси')});
        const message = E('p', {class: 'kedrtm-proxy-message', role: 'status'});
        const pending = new Map();
        const proxyViews = new Map();
        const pingValues = new Map();
        let pingLabels = new Map();
        let pingRunning = false;
        let submitting = false, routingLocked = false, reloadSequence = 0;
        let pollTimer = null, polling = false;
        let progress, startingId;
        let proxyOrder = data.proxy_order || [];
        let confirmedOrder = proxyOrder, orderWrite = Promise.resolve();
        const orderError = _('Не удалось сохранить порядок прокси.');
        async function reload(afterJob = false) {
            const sequence = ++reloadSequence;
            const canReplace = () => sequence === reloadSequence && root.isConnected &&
                (afterJob || (!routingLocked && !submitting && !pending.size));
            try {
                if (!canReplace()) return false;
                const pendingOrder = orderWrite;
                await pendingOrder;
                const fresh = await page.load();
                if (!canReplace() || pendingOrder !== orderWrite) return false;
                root.replaceWith(page.render({...fresh, power, onReload, openJournal, openNewRule, onSaveProgress}));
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
        const routing = routingPage.create(routingData, {redraw: drawRoutes, reload, openJournal, openNewRule,
            onMeasurements: updateProxyMeasurements, onSubscriptionOpen,
            onSaveProgress(visible) {
                methodControls.inert = visible;
                onSaveProgress?.(visible);
            },
            lock(value) {
                if (routingLocked === value) return;
                routingLocked = value;
                updateProxyControls();
            }});
        routing.bindProxyGrid(methodControls, order => {
            proxyOrder = order;
            orderWrite = orderWrite.then(async () => {
                try {
                    confirmedOrder = await writeOrder(order, false);
                    if (message.textContent === orderError) message.textContent = '';
                } catch (_) {
                    if (proxyOrder !== order) return;
                    proxyOrder = confirmedOrder;
                    draw(false);
                    message.textContent = orderError;
                }
            });
        });
        root.tabActions = routing.actions;
        root.refresh = async () => {
            if (!routingLocked && !submitting && !pending.size) return reload();
            try {
                const [fresh] = await Promise.all([read(), routing.refreshVpn()]);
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
            proxy.icon_sha256 = sha256;
            for (const methods of [policy.methods, routingData.methods]) {
                const method = methods?.find(item => item.id === proxy.id);
                if (method) method.icon_sha256 = sha256;
            }
            const id = CSS.escape(proxy.id);
            for (const card of root.querySelectorAll(`[data-method-id="${id}"], [data-proxy-id="${id}"]`))
                card.querySelector('.kedrtm-method-heading h4 .kedrtm-item-icon')
                    ?.replaceWith(icons.proxy({...proxy, icon_sha256: sha256}));
        }
        async function poll() {
            pollTimer = null;
            if (!root.isConnected || !pending.size) { endProgress(); return; }
            pending.forEach((at, id) => {
                if (Date.now() - at <= 120000) return;
                pending.delete(id);
                if (id === startingId) finishProgress(_('Истекло время ожидания. Обновите страницу, чтобы проверить состояние прокси.'), true);
            });
            if (!pending.size) {
                updateProxyControls();
                return;
            }
            const tracked = new Map(pending);
            const revision = policy.revision;
            polling = true;
            try {
                const current = await read();
                if (!current || current.error) throw new Error(_('Не удалось прочитать состояние.'));
                if (!root.isConnected || policy.revision !== revision) return;
                policy = current;
                for (const [id, at] of tracked) {
                    if (pending.get(id) !== at) continue;
                    const runtime = (current.runtime || {})[id];
                    if (runtime && !runtime.job_running && !['queued', 'starting', 'stopping'].includes(runtime.phase)) {
                        pending.delete(id);
                        if (id === startingId && !submitting) {
                            if (runtime.running) finishProgress(_('Прокси запущен.'));
                            else {
                                const method = current.methods.find(item => item.id === id);
                                const reason = method && status(method, runtime).detail;
                                finishProgress([_('Не удалось запустить прокси.'), reason].filter(Boolean).join(' '), true);
                            }
                        }
                    }
                }
                draw(current.revision !== revision);
            } catch (error) {
                if (!submitting) finishProgress(_('Не удалось обновить состояние. Команда не будет отправлена повторно.'), true);
            } finally {
                polling = false;
                if (pending.size) pollTimer = setTimeout(poll, 1500);
            }
        }
        function endProgress() { progress?.end(); progress = null; startingId = null; }
        function finishProgress(text, error = false) {
            const handle = progress;
            progress = null;
            startingId = null;
            if (!handle) return;
            if (error) handle.choose(text, [_('Закрыть')]).finally(() => handle.end());
            else handle.finish(text);
        }
        async function startMethod(method) {
            if (submitting || pending.has(method.id) || power?.blocksMethodActions('start')) return;
            submitting = true;
            message.textContent = '';
            endProgress();
            progress = progressDialog.begin(_('Запуск прокси'), _('Отправка команды…'));
            startingId = method.id;
            try {
                const result = await action(method.id, 'start', policy.revision);
                if (result?.error) {
                    finishProgress(_('Не удалось запустить прокси. %s').format(result.error), true);
                    return;
                }
                if (!result) throw new Error();
                if (result.revision) policy.revision = result.revision;
                progress.update(_('Команда принята. Проверка состояния…'));
            } catch (_) {
                progress.update(_('Ответ не получен. Проверяем состояние прокси…'));
            } finally {
                if (startingId === method.id) trackAction(method.id);
                submitting = false;
                updateProxyControls();
            }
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
            if (!pollTimer && !polling) pollTimer = setTimeout(poll, 0);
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
        function showPing(label, sample, unavailableReason) {
            const value = sample?.rtt_ms;
            const timeout = value === null;
            const text = Number.isFinite(value) ? Math.round(value) + ' ' + _('мс') : timeout ? _('Нет ответа') : '—';
            const title = unavailableReason || (timeout ? _('Сервер прокси не ответил на ICMP-запрос') : _('Пинг до сервера прокси (ICMP)'));
            if (label.textContent !== text) label.textContent = text;
            if (label.title !== title) label.title = title;
            label.classList.toggle('kedrtm-ping-timeout', timeout);
        }
        function updateProxyMeasurements() {
            const unavailable = unavailableMethods();
            for (const dot of methodControls.querySelectorAll('[data-proxy-tunnel]')) {
                const proxy = dot.dataset.proxyTunnel;
                routing.decorateProxyStatus(dot, proxy, dot.dataset.proxyDisabled === 'true' ?
                    _('Сервер выключен') : unavailable.get(proxy.split('--')[0]));
            }
            pingLabels = new Map();
            const open = root.querySelectorAll('.kedrtm-subscription[open] [data-subscription-ping]');
            for (const latency of [...open, ...methodControls.querySelectorAll('[data-proxy-latency]')]) {
                const node = latency.dataset.subscriptionPing;
                const proxy = node || latency.dataset.proxyLatency;
                const unavailableReason = node ? null : unavailable.get(proxy);
                const sample = unavailableReason ? null : pingValues.get(proxy);
                if (!pingLabels.has(proxy)) pingLabels.set(proxy, []);
                pingLabels.get(proxy).push(latency);
                showPing(latency, sample, unavailableReason);
            }
        }
        const pingVisible = () => root.isConnected && root.closest('[role=tabpanel]')?.style.display !== 'none';
        const labelVisible = label => label.isConnected && (!label.dataset.subscriptionPing || label.closest('details')?.open);
        async function measurePings(includeRegular) {
            if (pingRunning || !pingVisible()) return;
            pingRunning = true;
            const unavailable = unavailableMethods();
            const regular = new Set(includeRegular ? (policy.methods || []).filter(method => !unavailable.has(method.id) &&
                !['zapret', 'telegram_ws', 'vless_subscription'].includes(method.kind)).map(method => method.id) : []);
            const measured = new Set();
            let labels, entries;
            try {
                while (pingVisible()) {
                    if (labels !== pingLabels) {
                        labels = pingLabels;
                        entries = labels.entries();
                    }
                    const batch = [];
                    for (const [id, cells] of entries) {
                        if (!measured.has(id) && (cells[0].dataset.subscriptionPing || regular.has(id)) && cells.some(labelVisible))
                            batch.push(id);
                        if (batch.length === 8) break;
                    }
                    if (!batch.length) break;
                    batch.forEach(id => measured.add(id));
                    try {
                        const reply = await ping(JSON.stringify(batch));
                        for (const id of batch) pingValues.set(id, reply?.proxies?.[id]);
                    } catch (_) {
                        for (const id of batch) pingValues.delete(id);
                    }
                    const unavailableNow = unavailableMethods();
                    for (const id of batch) {
                        for (const label of pingLabels.get(id) || []) {
                            const reason = label.dataset.subscriptionPing ? null : unavailableNow.get(id);
                            if (labelVisible(label)) showPing(label, reason ? null : pingValues.get(id), reason);
                        }
                    }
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
        function onSubscriptionOpen() {
            updateProxyMeasurements();
            void measurePings(false);
        }
        function updateProxyControls() {
            for (const [id, {actions}] of proxyViews) {
                const runtime = policy.runtime?.[id] || {};
                const locked = routingLocked || submitting || pending.has(id) || runtime.job_running ||
                    ['queued', 'starting', 'stopping'].includes(runtime.phase);
                for (const button of actions) {
                    const action = button.dataset.methodAction;
                    const disabled = !!(locked ||
                        ['start', 'stop-method'].includes(action) &&
                        power?.blocksMethodActions(action === 'stop-method' ? 'stop' : action));
                    if (button.disabled !== disabled) button.disabled = disabled;
                }
            }
            addProxy.disabled = submitting || routingLocked;
        }
        function drawRoutes(changed, rebuild) {
            routing.drawCatalogs(changed, rebuild);
        }
        function draw(redrawRules = true) {
            const cards = [];
            let changedCards = false;
            const methods = new Map((policy.methods || []).map(method => [method.id, method]));
            for (const id of proxyViews.keys()) {
                if (!methods.has(id)) {
                    proxyViews.delete(id);
                    redrawRules = true;
                }
            }
            for (const id of new Set([...proxyOrder, ...methods.keys()])) {
                const method = methods.get(id);
                if (!method) continue;
                const runtime = (policy.runtime || {})[method.id] || {};
                const methodKey = JSON.stringify(method);
                const statusKey = JSON.stringify([runtime.running, runtime.phase, runtime.error, runtime.settings_changed]);
                const previous = proxyViews.get(id);
                if (previous?.methodKey === methodKey && previous.statusKey === statusKey) {
                    cards.push(previous.card);
                    continue;
                }
                changedCards = true;
                redrawRules ||= previous?.methodKey !== methodKey;
                const subscription = method.kind === 'vless_subscription';
                const actions = [
                    proxyCard.button('edit', _('Редактировать'), () => editor.open({method, methods: policy.methods, coreProxyKinds: policy.core_proxy_kinds,
                        revision: policy.revision, running: !!runtime.running, onSaved: updated, onAction: trackAction,
                        onIconSaved: sha256 => updateProxyIcon(method, sha256)})),
                    proxyCard.button('remove', _('Удалить'), () => editor.remove({method, revision: policy.revision,
                        onRemove: routing.removeMethod}), 'cbi-button-remove')
                ];
                if (subscription) {
                    actions.unshift(proxyCard.button('refresh', _('Обновить подписку'),
                        () => routing.refreshSubscription(method.id, policy.revision)));
                } else if (method.managed && !coreProxy.isInline(method)) {
                    if (!runtime.running) {
                        actions.unshift(proxyCard.button('start', _('Запустить'),
                            () => startMethod(method), 'cbi-button-action'));
                    }
                    if (runtime.running || method.enabled !== false) {
                        const stop = proxyCard.button('stop', _('Остановить прокси'),
                            () => stopMethod(method));
                        stop.dataset.methodAction = 'stop-method';
                        actions.unshift(stop);
                    }
                }
                const state = status(method, runtime);
                const dot = E('span', {class: 'kedrtm-probe-dot', 'data-proxy-tunnel': method.id, role: 'img'});
                const icon = E('button', {type: 'button', class: 'kedrtm-proxy-icon-button', 'data-proxy-icon': method.id,
                    title: _('Изменить иконку'), 'aria-label': _('Изменить иконку'),
                    click: () => icons.edit('proxy', method, sha256 => updateProxyIcon(method, sha256))}, icons.proxy(method));
                const card = proxyCard.render(method, {
                    icon,
                    name: E('span', {title: state.text}, method.label || method.id), dot, detail: state.detail, actions,
                    children: subscription ? proxyCard.subscription(method, (server, id) => ({dot: E('span', {
                        class: 'kedrtm-probe-dot', role: 'img', 'data-proxy-tunnel': id, 'data-proxy-disabled': String(!server.enabled)
                    })}), onSubscriptionOpen) : null,
                    latency: subscription || method.kind === 'zapret' ? null :
                        E('span', {class: 'kedrtm-proxy-latency', 'data-proxy-latency': method.id})
                });
                card.dataset.methodId = method.id;
                if (method.module_disabled) {
                    card.dataset.moduleInactive = 'true';
                    card.inert = true;
                }
                const next = method.module_disabled ? card : routing.bindProxyDrag(card, method.id);
                if (previous?.card.querySelector('.kedrtm-subscription[open]')) {
                    const details = next.querySelector('.kedrtm-subscription');
                    if (details) details.open = true;
                }
                proxyViews.set(id, {card: next, actions: [...actions, icon], methodKey, statusKey});
                cards.push(next);
            }
            if (redrawRules) routing.drawCatalogs?.();
            const remaining = new Set(cards);
            for (const card of [...methodControls.children]) {
                if (!remaining.has(card)) card.remove();
            }
            cards.forEach((card, index) => {
                const current = methodControls.children[index];
                if (current !== card) methodControls.insertBefore(card, current || null);
            });
            updateProxyControls();
            if (redrawRules || changedCards) updateProxyMeasurements();
        }
        listing.append(proxySection, ...(routing.exceptions ? [routing.exceptions] : []), routing.catalogs);
        root.append(message, routing.firstStart, listing); draw(); routing.resume();
        setTimeout(pollPing, 0);
        return root;
    }
});
