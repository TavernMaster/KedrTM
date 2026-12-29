'use strict';
'require baseclass';
'require rpc';
'require routermanager.system_exceptions_v1 as systemExceptions';
'require ui';
'require routermanager.dns_editor_v1 as dnsEditor';
'require routermanager.jobs_v16 as jobs';
'require routermanager.activation_v12 as activation';
'require routermanager.catalog_display_v7 as display';
'require routermanager.rule_icons_v13 as icons';
'require routermanager.proxy_card_v24 as proxyCard';
'require routermanager.benchmark_v21 as benchmark';

const read = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'routing_read'});
const readVpn = rpc.declare({object: 'luci.kedrtm', method: 'vpn_read'});
const probeStatus = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'route_probe_status'});
const byName = new Intl.Collator(undefined, {numeric: true, sensitivity: 'base'});

function searchTerms(value) {
    return value.normalize('NFKC').toLowerCase().split(/\s+/).filter(Boolean);
}

function matchesSearch(value, terms) {
    const text = value.normalize('NFKC').toLowerCase();
    return terms.every(term => text.includes(term));
}
const protocols = ['tcp', 'udp'];
const routeLayoutFields = ['method', 'explicit', 'exclude_devices', 'dns', 'failover',
    'disabled_methods', 'zapret_strategies'];
const routeFields = [...routeLayoutFields, 'quic_mode', 'kill_switch', 'balance_mode'];

function quicMode(route) {
    return route.quic_mode || (route.force_tcp ? 'off' : 'auto');
}

function sameRouteFields(left, right, fields = routeFields) {
    return fields.every(name => name === 'quic_mode' ? quicMode(left) === quicMode(right) :
        JSON.stringify(left[name] ?? null) === JSON.stringify(right[name] ?? null));
}

function assignedProxies(route) {
    return route.failover ?? (route.method && route.method !== 'direct' ? [route.method] : []);
}

function hasOptions(route) {
    return !!(route.dns || quicMode(route) !== 'auto' || route.kill_switch || route.balance_mode || route.exclude_devices?.length);
}

function button(label, click, {disabled = false, ...attrs} = {}) {
    const control = E('button', {class: 'btn', type: 'button', click, ...attrs}, label);
    control.disabled = disabled;
    return control;
}

function dialogActions(label, confirm) {
    return E('div', {class: 'kedrtm-form-actions'}, [button(_('Отмена'), () => ui.hideModal()),
        button(label, confirm, {class: 'btn cbi-button-action'})]);
}

function field(label, control) {
    return E('label', {class: 'kedrtm-field'}, [E('span', {}, label), control]);
}

function settingsScope(group, rows) {
    const sources = protocol => rows.filter(row => row.protocol === protocol).map(row => row.item);
    const tcp = sources('tcp'), udp = sources('udp');
    const names = items => items.map(display.source).join(', ');
    if (tcp.length === udp.length && tcp.every((item, index) => item === udp[index]))
        return tcp.length === group.sources.length ? '' : names(tcp);

    const line = (protocol, items) => E('span', {}, [
        E('b', {}, protocol), items.length < group.sources.length ? E('span', {}, names(items)) : ''
    ]);
    return E('span', {class: 'kedrtm-rule-scope'}, [
        tcp.length ? line('TCP', tcp) : '', udp.length ? line('UDP', udp) : ''
    ]);
}

function create(data, {redraw, reload, lock, openJournal, openNewRule, onMeasurements, onSubscriptionOpen, onSaveProgress}) {
    const drafts = new Map(), fakeipDrafts = new Map(), removedRules = new Set();
    const distributions = new Map();
    const cardSubscriptions = new WeakMap();
    const ruleControls = new WeakMap();
    const active = data.core?.phase === 'active' && data.core.api_ready && data.core.capture_applied;
    const savedPending = active && data.core.desired_policy_matches === false;
    const methods = data.methods?.length ? data.methods : [{id: 'direct', label: 'DIRECT'}];
    const methodsById = new Map(methods.map(method => [method.id, method]));
    const pathCounts = new Map(methods.map(method => [method.id,
        method.enabled === false || method.module_disabled ? 0 :
            method.kind === 'vless_subscription' ? method.subscription?.servers.filter(server => server.enabled).length || 0 : 1]));

    function hasProxyChoice({route, protocol}) {
        let count = 0;
        for (const id of assignedProxies(route)) {
            if (route.disabled_methods?.includes(id)) continue;
            if (protocol === 'udp' && ['http', 'ssh', 'shadowtls'].includes(methodsById.get(id)?.kind)) continue;
            count += pathCounts.get(id) || 0;
            if (count > 1) return true;
        }
        return false;
    }
    const names = new Map(methods.map(item => [item.id, item.label || item.id]));
    const groups = display.group(data.categories);
    const groupByCatalog = new Map(groups.flatMap(group => group.sources.map(item => [item.id, group.id])));
    const savedOrder = [...new Set([...(data.rule_order || []).map(id => groupByCatalog.get(id)).filter(Boolean),
        ...groups.map(group => group.id)])];
    let ruleOrder = savedOrder.slice();
    const orderChanged = () => ruleOrder.some((id, index) => id !== savedOrder[index]);
    const catalogRevisions = new Map((data.categories || []).map(item => [item.id, item.routing_revision]));
    let activationBusy = false, drag = null;
    const observer = jobs.observer({
        lock: updateBusy,
        inlineProgress(action) {
            if (action === 'assign' || action === 'apply') return inlineProgress;
        },
        async done(result, progress) {
            if (!['applied', 'saved', 'unchanged', 'rolled_back', 'ready'].includes(result.phase)) return;
            for (;;) {
                progress.update(_('Обновляем список правил…'));
                if (await reload(true)) break;
                if (!catalogs.isConnected) return;
                const decision = await progress.choose(_('Не удалось обновить список правил.'),
                    [_('Повторить обновление'), _('Перезагрузить страницу')]);
                if (decision === 1) { window.location.reload(); return; }
            }
            if (result.method_stopped) return _('Прокси остановлен.');
            if (result.method_removed) return _('Прокси удалён.');
            if (result.action === 'subscription_refresh') {
                if (result.phase === 'applied') return _('Подписка обновлена.');
                if (result.phase === 'unchanged') return _('Список серверов уже актуален.');
                if (result.phase === 'saved') return active
                    ? _('Подписка сохранена. Нажмите «Применить», чтобы использовать новый список.')
                    : _('Подписка обновлена. Новый список будет использован при включении маршрутизации.');
            }
        }
    });

    let savingVpn = false;
    const exceptions = data.system_exceptions !== undefined ? systemExceptions.create(data, updateControls, value => {
        savingVpn = value;
        updateBusy();
    }) : null;
    function busy() { return savingVpn || activationBusy || observer.busy(); }
    function dirty() { return exceptions?.dirty() || drafts.size > 0 || fakeipDrafts.size > 0 || removedRules.size > 0 || orderChanged(); }
    function updateControls() {
        const blocked = busy();
        controls.hidden = blocked || (!dirty() && !savedPending);
        apply.disabled = controls.hidden;
        reset.hidden = !dirty();
        reset.disabled = blocked || reset.hidden;
        lock(blocked || dirty());
    }
    function draw(changed, rebuild) {
        if (changed) for (const id of changed) distributions.delete(id);
        redraw(changed, rebuild);
    }
    function update(changed, rebuild) {
        updateControls();
        draw(changed, rebuild);
    }
    function updateBusy() {
        updateControls();
        if (draggedRule) clearRuleDrag();
        if (draggedProxy) clearProxyDrag();
        const locked = busy();
        addRule.disabled = locked;
        catalogs.inert = locked;
        if (exceptions) exceptions.node.inert = locked;
    }

    function current(item, protocol) { return drafts.get(item.id + ':' + protocol) || item[protocol]; }
    function allRoutes(group) {
        return group.sources.flatMap(item => protocols.map(protocol => ({item, protocol, route: current(item, protocol)})));
    }
    function assignedToMethod(group) {
        return allRoutes(group).some(({route}) => route.explicit && route.method !== 'direct');
    }

    function stage(rows) {
        const changed = new Set(), rebuild = new Set();
        for (const {item, protocol, route} of rows) {
            const key = item.id + ':' + protocol, saved = item[protocol];
            const before = current(item, protocol);
            const next = route.method === 'direct' && !route.failover ? {method: 'direct', explicit: false, exclude_devices: []} :
                {...route, explicit: true};
            const disabled = assignedProxies(next).filter(id => next.disabled_methods?.includes(id));
            if (disabled.length) next.disabled_methods = disabled;
            else delete next.disabled_methods;
            const overrides = Object.entries(next.zapret_strategies || {}).filter(([id]) => assignedProxies(next).includes(id));
            if (overrides.length) next.zapret_strategies = Object.fromEntries(overrides.sort(([left], [right]) => left.localeCompare(right)));
            else delete next.zapret_strategies;
            if (sameRouteFields(next, saved)) drafts.delete(key);
            else drafts.set(key, {item, protocol, ...next});
            const id = groupByCatalog.get(item.id);
            changed.add(id);
            if (!sameRouteFields(before, current(item, protocol), routeLayoutFields)) rebuild.add(id);
        }
        update(changed, rebuild);
    }

    function operations() {
        const removed = new Set(groups.filter(group => removedRules.has(group.id))
            .flatMap(group => group.sources.map(item => item.id)));
        const edits = [...drafts.values()].filter(({item}) => !removed.has(item.id))
            .map(({item, protocol, explicit, method, exclude_devices, force_tcp, quic_mode, dns, failover, kill_switch, balance_mode, disabled_methods, zapret_strategies}) =>
            ({operation: 'assign', catalog: item.id, network: protocol, method: explicit ? method : null,
                ...(explicit && protocol === 'udp' ? {quic_mode: quicMode({force_tcp, quic_mode})} : {}),
                ...(explicit ? {exclude_devices, dns: dns ?? null, disabled_methods: disabled_methods ?? null} : {}),
                ...(explicit && (balance_mode || item[protocol].balance_mode) ? {balance_mode: balance_mode ?? null} : {}),
                ...(explicit && protocol === 'tcp' && (zapret_strategies || item.tcp.zapret_strategies)
                    ? {zapret_strategies: zapret_strategies ?? null} : {}),
                ...(failover ? {failover, kill_switch: !!kill_switch} : {})}));
        // Preserve a shared TCP/UDP chain when only its QUIC setting changed.
        for (const edit of edits) {
            if (edit.network !== 'udp' || !edit.method || drafts.has(edit.catalog + ':tcp')) continue;
            const {item, ...route} = drafts.get(edit.catalog + ':udp');
            if (item.tcp.explicit && item.tcp.order === item.udp.order &&
                sameRouteFields(route, item.udp, routeFields.filter(name => name !== 'quic_mode'))) {
                delete edit.network;
            }
        }
        const matched = new Map();
        const combined = new Set();
        for (const edit of edits) {
            if (!edit.failover || !edit.network) continue;
            const {network, quic_mode, ...shared} = edit;
            const signature = JSON.stringify(shared);
            if (!matched.has(signature)) matched.set(signature, edit);
            else {
                const other = matched.get(signature);
                const udp = network === 'udp' ? edit : other;
                combined.add(other);
                combined.add(edit);
                matched.set(signature, {...shared, quic_mode: udp.quic_mode});
            }
        }
        return edits.filter(edit => !combined.has(edit)).concat(
            [...matched.values()].filter(edit => !edit.network),
            [...fakeipDrafts].filter(([catalog]) => !removed.has(catalog))
                .map(([catalog, enabled]) => ({operation: 'set_catalog_fakeip', catalog, enabled})),
            [...removed].map(catalog => ({operation: 'unassign_rule', catalog})));
    }

    function methodSelect(exclude) {
        const options = methods.filter(method => method.id !== 'direct' && method.id !== exclude).map(method =>
            E('option', {value: method.id}, (method.label || method.id) + (method.enabled === false ? ' · ' + _('выключен') : '')));
        return E('select', {'aria-label': _('Способ обхода')}, options);
    }

    function move(group, from, rows) {
        const select = methodSelect(from);
        ui.showModal(_('Переместить правило'), [E('p', {}, group.label), field(_('Способ обхода'), select),
            dialogActions(_('Переместить'), () => {
                if (busy() || !select.value) return;
                stage(rows.map(row => ({...row, route: {...row.route, method: select.value}})));
                ui.hideModal();
            })]);
    }

    function advanced(group, rows) {
        const fakeip = group.sources.map(item => {
            const toggle = E('input', {type: 'checkbox', role: 'switch', 'data-catalog-fakeip': item.id});
            toggle.checked = fakeipDrafts.get(item.id) ?? (item.fakeip !== false);
            const title = group.sources.length === 1 ? _('FakeIP') : _('FakeIP') + ' · ' + display.source(item);
            const label = E('label', {class: 'kedrtm-rule-switch kedrtm-switch',
                title: _('Выдавать подставные IPv4-адреса для доменов правила')}, [E('span', {}, title), toggle]);
            return {item, toggle, label};
        });
        const byOptions = new Map();
        for (const row of rows) {
            const {route} = row;
            const key = JSON.stringify([route.dns ?? null, [...(route.exclude_devices || [])].sort()]);
            if (!byOptions.has(key)) byOptions.set(key, []);
            byOptions.get(key).push(row);
        }
        const forms = [...byOptions.values()].map((shared, index) => {
            const {route} = shared[0];
            const udp = shared.filter(row => row.protocol === 'udp');
            const dns = dnsEditor.make(route.dns, _('Запросы к этому DNS пойдут через прокси правила.'));
            const initialDns = JSON.stringify(dns.read());
            const excluded = new Set(route.exclude_devices || []);
            const known = [...(data.devices || [])];
            for (const ip of excluded)
                if (!known.some(device => device.ip === ip)) known.push({ip, label: ip});
            const choices = known.map(device => {
                const checkbox = E('input', {type: 'checkbox', 'data-ip': device.ip});
                checkbox.checked = excluded.has(device.ip);
                return {device, checkbox};
            });
            const devicesList = E('div', {class: 'kedrtm-device-choices'}, choices.map(({device, checkbox}) =>
                E('label', {}, [checkbox, E('span', {}, device.label || device.ip),
                    device.label && device.label !== device.ip ? E('small', {}, device.ip) : ''])));
            const count = E('span', {class: 'kedrtm-exception-count'});
            function updateCount() {
                const total = choices.filter(({checkbox}) => checkbox.checked).length;
                count.textContent = total ? String(total) : '';
            }
            devicesList.addEventListener('change', updateCount);
            updateCount();
            const devices = E('details', {class: 'kedrtm-device-exceptions'}, [
                E('summary', {}, [E('span', {}, _('Исключения для устройств')), count]), devicesList]);
            const modes = new Set(udp.map(row => quicMode(row.route)));
            const quic = E('select', {name: 'quic_mode', 'aria-label': _('QUIC'),
                title: _('Авто отключает QUIC только для адресов, где QUIC не отвечает, а HTTP/2 работает.')}, [
                ...(modes.size > 1 ? [E('option', {value: ''}, _('Разные значения'))] : []),
                E('option', {value: 'auto'}, _('Авто')),
                E('option', {value: 'off'}, _('Выкл')),
                E('option', {value: 'on'}, _('Вкл'))
            ]);
            quic.value = modes.size > 1 ? '' : [...modes][0] || 'auto';
            const title = settingsScope(group, shared);
            const settings = E('div', {class: 'kedrtm-route-fields'}, [
                byOptions.size === 1 && title ? E('strong', {}, title) : '',
                udp.length ? field(_('QUIC'), quic) : '', dns.node, choices.length ? devices : '']);
            const node = byOptions.size === 1 ? settings : E('details', {class: 'kedrtm-route-details'}, [
                E('summary', {}, E('span', {}, title)), settings]);
            if (byOptions.size > 1) node.open = index === 0;
            return {
                node,
                value: () => {
                    const chosen = new Set(choices.filter(({checkbox}) => checkbox.checked).map(({device}) => device.ip));
                    const retained = [...excluded].filter(ip => chosen.delete(ip));
                    const server = dns.read(), exclude_devices = [...retained, ...chosen];
                    const dnsChanged = JSON.stringify(server) !== initialDns;
                    const devicesChanged = retained.length !== excluded.size || chosen.size > 0;
                    return shared.flatMap(row => {
                        const quicChanged = row.protocol === 'udp' && quic.value && quic.value !== quicMode(row.route);
                        if (!dnsChanged && !devicesChanged && !quicChanged) return [];
                        const next = {...row.route,
                            ...(dnsChanged ? {dns: server} : {}),
                            ...(devicesChanged ? {exclude_devices} : {}),
                            ...(quicChanged ? {quic_mode: quic.value} : {})};
                        if (next.method === 'direct' && !next.failover && hasOptions(next))
                            Object.assign(next, {failover: [], kill_switch: false});
                        return [{...row, route: next}];
                    });
                }
            };
        });
        const settings = E('div', {class: 'kedrtm-rule-options'}, [
            ...fakeip.map(({label}) => label), ...forms.map(form => form.node)]);
        const modal = ui.showModal(group.name, [settings, dialogActions(_('Готово'), () => {
            if (busy()) return;
            for (const {item, toggle} of fakeip) {
                if (toggle.checked === (item.fakeip !== false)) fakeipDrafts.delete(item.id);
                else fakeipDrafts.set(item.id, toggle.checked);
            }
            stage(forms.flatMap(form => form.value()));
            ui.hideModal();
        })]);
        modal?.querySelector(':scope > h4')?.prepend(icons.rule(display.primary(group)));
    }

    function clearDrag() {
        drag = null;
        document.querySelectorAll('.kedrtm-drop-target').forEach(card => card.classList.remove('kedrtm-drop-target'));
    }

    function bindDrop(card, method) {
        card.addEventListener('dragover', event => {
            if (!drag || drag.method === method || busy()) return;
            event.preventDefault();
            event.dataTransfer.dropEffect = 'move';
            card.classList.add('kedrtm-drop-target');
        });
        card.addEventListener('dragleave', event => {
            if (!card.contains(event.relatedTarget)) card.classList.remove('kedrtm-drop-target');
        });
        card.addEventListener('drop', event => {
            if (!drag || drag.method === method || busy()) return;
            event.preventDefault();
            const {rows} = drag;
            clearDrag();
            stage(rows.map(row => ({...row, route: {...row.route, method}})));
        });
        return card;
    }

    function add(method) {
        const available = groups.filter(group => !assignedToMethod(group));
        const search = E('input', {type: 'search', placeholder: _('Найти правило'), 'aria-label': _('Найти правило')});
        const select = E('select', {'aria-label': _('Правило'), 'data-available-catalogs': 'true', size: 7});
        function show() {
            const query = search.value.trim().toLowerCase();
            select.replaceChildren(...available.filter(group => group.label.toLowerCase().includes(query))
                .map(group => E('option', {value: group.id}, group.label)));
            if (select.options.length) select.selectedIndex = 0;
        }
        search.addEventListener('input', show); show();
        ui.showModal(_('Добавить правило') + ' · ' + names.get(method), [E('div', {class: 'kedrtm-catalog-picker'}, [search, select]),
            dialogActions(_('Добавить'), () => {
                const group = available.find(item => item.id === select.value);
                if (!group || busy()) return;
                stage(allRoutes(group).map(row => ({...row, route: {...row.route, method}})));
                ui.hideModal();
            })]);
    }

    function forMethod(method, controls) {
        const entries = [];
        const movable = !busy() && methods.some(target => target.id !== method && target.id !== 'direct');
        for (const group of groups) {
            const rows = allRoutes(group).filter(({route}) => route.explicit && route.method === method);
            if (!rows.length) continue;
            const networks = protocols.filter(protocol => rows.some(row => row.protocol === protocol));
            const card = E('li', {class: 'kedrtm-route-item', 'data-route-catalog': group.id, draggable: String(movable)}, [
                button('⠿', () => move(group, method, rows), {class: 'btn kedrtm-route-icon kedrtm-drag-handle',
                    title: _('Переместить правило'), 'aria-label': _('Переместить правило'), 'data-move-catalog': 'true', disabled: !movable}),
                E('span', {class: 'kedrtm-route-name'}, [group.label, networks.length === 1 ? E('small', {}, networks[0].toUpperCase()) : '']),
                E('div', {class: 'kedrtm-route-actions'}, [
                    button('✎', () => advanced(group, rows), {class: 'btn kedrtm-route-icon', title: _('Настройки правила'),
                        'aria-label': _('Настройки правила'), 'data-catalog-settings': 'true', disabled: busy()}),
                    button('×', () => stage(rows.map(row => ({...row, route: {method: 'direct'}}))),
                        {class: 'btn kedrtm-route-icon', title: _('Снять назначение'), 'aria-label': _('Снять назначение'),
                            'data-remove-catalog': 'true', disabled: busy()})])
            ]);
            card.addEventListener('dragstart', event => {
                if (!movable || busy()) { event.preventDefault(); return; }
                drag = {method, rows};
                event.dataTransfer.effectAllowed = 'move';
                event.dataTransfer.setData('text/plain', group.label);
            });
            card.addEventListener('dragend', clearDrag);
            entries.push(card);
        }
        const addLabel = _('Добавить правило');
        const plus = E('span', {class: 'kedrtm-add-catalog-icon', 'aria-hidden': 'true'});
        const addCatalog = button(plus, () => add(method), {
            class: 'btn kedrtm-method-icon', title: addLabel, 'aria-label': addLabel,
            'data-add-catalog': 'true', disabled: busy() || groups.every(assignedToMethod)});
        return E('div', {class: 'kedrtm-card-catalogs'}, [entries.length ? E('ul', {}, entries) : '',
            E('div', {class: 'kedrtm-card-footer'}, controls ? [addCatalog, controls] : [addCatalog])]);
    }

    const catalogCards = E('div', {class: 'kedrtm-method-grid kedrtm-catalog-cards'});
    const distributionSearch = E('input', {
        type: 'search', 'data-distribution-search': 'true', 'aria-label': _('Поиск по названию правила'),
        placeholder: _('Название правила')
    });
    const proxyFilter = E('select', {'data-distribution-filter': 'true', 'aria-label': _('Фильтр по прокси')}, [
        E('option', {value: ''}, _('Все прокси')),
        ...methods.filter(method => method.id !== 'direct').sort((a, b) => byName.compare(names.get(a.id), names.get(b.id)))
            .map(method => E('option', {value: method.id}, names.get(method.id)))
    ]);
    const filterCatalogs = () => drawCatalogs(new Set());
    distributionSearch.addEventListener('input', filterCatalogs);
    proxyFilter.addEventListener('change', filterCatalogs);
    const catalogs = E('section', {'aria-labelledby': 'kedrtm-distribution-heading'}, [
        E('header', {class: 'kedrtm-section-header'}, [
            E('h3', {id: 'kedrtm-distribution-heading'}, _('Распределение')),
            E('div', {class: 'kedrtm-distribution-tools'}, [distributionSearch, proxyFilter])
        ]),
        catalogCards
    ]);
    const openedRules = new Set();
    const proxyMeasurements = new WeakMap();
    const proxyTargets = new WeakMap();
    let measurements = {};
    let probeReadFailed = false;
    let draggedProxy = null;
    let draggedRule = null;
    const ruleDragType = 'application/x-kedrtm-rule';

    const slides = new WeakMap();
    function slotAt(parent, order, event, eligible = () => true) {
        const origin = parent.getBoundingClientRect();
        const x = event.clientX - origin.left - parent.clientLeft + parent.scrollLeft;
        const y = event.clientY - origin.top - parent.clientTop + parent.scrollTop;
        // Layout offsets stay put while a neighboring card is visually sliding into its slot.
        return order.findIndex(node => eligible(node) &&
            x >= node.offsetLeft && x < node.offsetLeft + node.offsetWidth &&
            y >= node.offsetTop && y < node.offsetTop + node.offsetHeight);
    }

    function animateSlides(positions) {
        if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        for (const [node, before] of positions) {
            slides.get(node)?.cancel();
            const next = node.getBoundingClientRect();
            const dx = before.left - next.left, dy = before.top - next.top;
            if (dx || dy) slides.set(node, node.animate([{transform: `translate(${dx}px,${dy}px)`}, {transform: 'none'}],
                {duration: 160, easing: 'ease-out'}));
        }
    }

    function slide(drag, event) {
        const {card, order} = drag;
        const to = slotAt(card.parentElement, order, event, node => !drag.rule || node.hasAttribute('data-proxy-drag'));
        const from = order.indexOf(card);
        if (to < 0 || from === to) return;
        const positions = new Map(order.filter(node => node !== card).map(node => [node, node.getBoundingClientRect()]));
        order.splice(from, 1);
        order.splice(to, 0, card);
        // Preview the new order while the drag source stays attached.
        order.forEach((node, index) => { node.style.order = index - order.length; });
        drag.moved = true;
        animateSlides(positions);
    }

    function clearRuleDrag() {
        clearSlides(draggedRule);
        draggedRule?.card.classList.remove('kedrtm-sorting');
        catalogCards.classList.remove('kedrtm-rule-drag-active');
        draggedRule = null;
    }

    function hoverRule(event) {
        if (!draggedRule || busy()) return;
        event.preventDefault();
        event.dataTransfer.dropEffect = 'move';
        slide(draggedRule, event);
    }
    catalogCards.addEventListener('dragenter', hoverRule);
    catalogCards.addEventListener('dragover', hoverRule);
    catalogCards.addEventListener('drop', event => {
        if (!draggedRule || busy() || event.dataTransfer.getData(ruleDragType) !== draggedRule.id) return;
        event.preventDefault();
        dropRule(draggedRule);
        clearRuleDrag();
    });

    function dropRule({card, order, moved}) {
        if (!moved) return;
        const visible = order.map(node => node.dataset.catalogChain);
        const shown = new Set(visible);
        let index = 0;
        ruleOrder = ruleOrder.map(id => shown.has(id) ? visible[index++] : id);
        catalogCards.insertBefore(card, order[order.indexOf(card) + 1] || addRule);
        updateControls();
    }

    function clearSlides(drag) {
        if (!drag?.moved) return;
        for (const node of drag.order) {
            slides.get(node)?.cancel();
            node.style.removeProperty('order');
        }
    }

    function previewInsertion(drag, chain) {
        const order = [...chain.children];
        const insertion = drag.insertion ||= {slot: E('li', {
            class: 'kedrtm-proxy-insertion' + (drag.card.classList.contains('kedrtm-proxy-wide') ? ' kedrtm-proxy-wide' : ''),
            'aria-hidden': 'true'
        })};
        const {slot} = insertion;
        const from = order.indexOf(slot);
        let to = slotAt(chain, order, drag);
        if (to < 0) {
            const rect = chain.getBoundingClientRect();
            if (from >= 0 && drag.clientX >= rect.left && drag.clientX < rect.right &&
                drag.clientY >= rect.top && drag.clientY < rect.bottom) return;
            to = order.length - (from >= 0 ? 1 : 0);
        }
        if (from === to) return;
        const positions = new Map(order.filter(node => node !== slot).map(node => [node, node.getBoundingClientRect()]));
        if (from >= 0) order.splice(from, 1);
        chain.insertBefore(slot, order[to] || null);
        insertion.index = to;
        animateSlides(positions);
    }

    function clearInsertion(drag) {
        if (!drag.insertion) return;
        const {slot} = drag.insertion;
        for (const node of slot.parentElement.children) slides.get(node)?.cancel();
        slot.remove();
        drag.insertion = null;
    }

    function clearProxyDrag() {
        const drag = draggedProxy;
        draggedProxy = null;
        drag.events.abort();
        clearTimeout(drag.hold);
        cancelAnimationFrame(drag.frame);
        drag.preview?.remove();
        drag.target?.classList.remove('kedrtm-drop-target');
        drag.card.classList.remove('kedrtm-sorting', 'kedrtm-drop-target');
        drag.card.parentElement?.classList.remove('kedrtm-proxy-drag-active');
        clearSlides(drag);
        clearInsertion(drag);
    }

    function pageScroller() {
        const page = document.scrollingElement;
        for (let node = catalogCards.parentElement; node && node !== document.body && node !== page; node = node.parentElement) {
            if (node.scrollHeight > node.clientHeight && /^(auto|scroll)$/.test(getComputedStyle(node).overflowY)) return node;
        }
        return page;
    }

    function hoverProxy(drag) {
        let target = document.elementFromPoint(drag.clientX, drag.clientY);
        while (target && ((drag.sortRules && target !== catalogCards) || !proxyTargets.get(target)?.accept(drag)))
            target = target.parentElement;
        const parent = drag.card.parentElement;
        const sorting = !!target && target === parent;
        if (!sorting && !drag.rule && drag.moved && drag.target === parent) {
            clearSlides(drag);
            drag.order = cardOrder(parent, drag.sortRules);
            drag.moved = false;
        }
        if (drag.target !== target) {
            drag.target?.classList.remove('kedrtm-drop-target');
            clearInsertion(drag);
        }
        drag.target = target;
        drag.card.classList.toggle('kedrtm-drop-target', sorting);
        if (sorting) slide(drag, drag);
        else if (target) {
            target.classList.add('kedrtm-drop-target');
            const chain = proxyTargets.get(target).chain;
            if (chain) previewInsertion(drag, chain);
        }
    }

    function scrollProxyAtEdge(drag, now) {
        if (!drag.card.isConnected || busy()) { clearProxyDrag(); return; }
        const {scroller, clientX, clientY} = drag;
        const bounds = scroller === document.scrollingElement ? null : scroller.getBoundingClientRect();
        const top = Math.max(0, bounds?.top ?? 0);
        const bottom = Math.min(window.innerHeight, bounds?.bottom ?? window.innerHeight);
        const edge = Math.min(96, (bottom - top) / 3);
        const elapsed = Math.min(32, now - drag.lastFrame);
        drag.lastFrame = now;
        if (edge > 0 && clientX >= 0 && clientX < window.innerWidth && clientY >= top && clientY < bottom) {
            const nav = drag.navigation?.getBoundingClientRect();
            const visibleTop = nav && nav.top <= drag.navigationTop + 1 ? nav.bottom : top;
            const strength = Math.max(0, 1 - (bottom - clientY) / edge) -
                Math.max(0, 1 - Math.max(0, clientY - visibleTop) / edge);
            if (strength) {
                const previous = scroller.scrollTop;
                scroller.scrollBy({top: strength * elapsed * 0.9, behavior: 'instant'});
                if (scroller.scrollTop !== previous) hoverProxy(drag);
            }
        }
        drag.frame = requestAnimationFrame(next => scrollProxyAtEdge(drag, next));
    }

    function startProxyDrag(drag) {
        const rect = drag.card.getBoundingClientRect();
        const preview = drag.card.cloneNode(false);
        preview.appendChild(drag.card.firstElementChild.cloneNode(true));
        preview.removeAttribute('data-method-id');
        preview.removeAttribute('data-proxy-id');
        preview.removeAttribute('data-proxy-drag');
        preview.removeAttribute('data-catalog-chain');
        preview.setAttribute('aria-hidden', 'true');
        preview.inert = true;
        preview.classList.add('kedrtm-proxy-drag-preview');
        preview.style.width = rect.width + 'px';
        (drag.card.closest('.kedrtm') || document.body).appendChild(preview);
        drag.preview = preview;
        drag.offsetX = drag.clientX - rect.left;
        drag.offsetY = drag.clientY - rect.top;
        drag.scroller = pageScroller();
        drag.navigation = drag.card.closest('.kedrtm')?.querySelector('.kedrtm-tabs');
        if (drag.navigation) drag.navigationTop = parseFloat(getComputedStyle(drag.navigation).top);
        preview.style.transform = `translate(${rect.left}px,${rect.top}px)`;
        drag.card.classList.add('kedrtm-sorting');
        drag.card.parentElement.classList.add('kedrtm-proxy-drag-active');
        drag.lastFrame = performance.now();
        drag.frame = requestAnimationFrame(now => scrollProxyAtEdge(drag, now));

        const {signal} = drag.events;
        window.addEventListener('wheel', event => {
            if (event.ctrlKey || !event.deltaY || event.shiftKey) return;
            event.preventDefault();
            event.stopPropagation();
            const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? drag.scroller.clientHeight : 1;
            drag.scroller.scrollBy({top: event.deltaY * unit, behavior: 'instant'});
            hoverProxy(drag);
        }, {capture: true, passive: false, signal});
        window.addEventListener('scroll', () => hoverProxy(drag), {capture: true, signal});
    }

    function suppressDragClick() {
        const options = {capture: true, once: true};
        const stop = event => { event.preventDefault(); event.stopImmediatePropagation(); };
        window.addEventListener('click', stop, options);
        setTimeout(() => window.removeEventListener('click', stop, options), 0);
    }

    function isProxyAssignable(id) {
        return id !== 'direct' && methods.some(method => method.id === id && method.kind !== 'telegram_ws' && !method.module_disabled);
    }

    function cardOrder(parent, sortRules) {
        return sortRules ? [...parent.querySelectorAll(':scope > [data-catalog-chain]')] : [...parent.children];
    }

    function bindCardDrag(card, id, rule, grip, sortRules = false) {
        grip?.addEventListener('contextmenu', event => event.preventDefault());
        (sortRules ? grip : card).addEventListener('pointerdown', event => {
            const touch = event.pointerType === 'touch';
            if (draggedProxy || draggedRule || busy() || event.button !== 0 ||
                (touch ? !event.isPrimary || !grip?.contains(event.target) : sortRules ||
                    event.target.closest('button, input, select, textarea, details'))) return;
            const {pointerId, clientX, clientY} = event;
            const events = new AbortController();
            const drag = {id, rule, sortRules, card, clientX, clientY, events, target: null,
                order: cardOrder(card.parentElement, sortRules)};
            draggedProxy = drag;
            if (touch) drag.hold = setTimeout(() => {
                if (!card.isConnected || busy()) { clearProxyDrag(); return; }
                startProxyDrag(drag);
            }, 380);
            const options = {capture: true, signal: events.signal};
            window.addEventListener('pointermove', moved => {
                if (moved.pointerId !== pointerId) return;
                if ((!touch && !moved.buttons) || !card.isConnected || busy()) { clearProxyDrag(); return; }
                if (!drag.preview) {
                    const distance = Math.hypot(moved.clientX - clientX, moved.clientY - clientY);
                    if (touch) {
                        if (distance > 9) clearProxyDrag();
                        return;
                    }
                    if (distance < 5) return;
                    startProxyDrag(drag);
                }
                moved.preventDefault();
                drag.clientX = moved.clientX;
                drag.clientY = moved.clientY;
                drag.preview.style.transform = `translate(${drag.clientX - drag.offsetX}px,${drag.clientY - drag.offsetY}px)`;
                hoverProxy(drag);
            }, options);
            window.addEventListener('pointerout', out => {
                if (!touch && out.pointerId === pointerId && !out.relatedTarget) clearProxyDrag();
            }, options);
            window.addEventListener('pointerup', released => {
                if (released.pointerId !== pointerId) return;
                if (drag.preview) {
                    if (released.isTrusted) suppressDragClick();
                    drag.clientX = released.clientX;
                    drag.clientY = released.clientY;
                    if (!busy()) hoverProxy(drag);
                }
                const target = drag.preview && !busy() ? proxyTargets.get(drag.target) : null;
                const position = drag.insertion?.index;
                clearProxyDrag();
                target?.drop(drag.id, drag, position);
            }, options);
            window.addEventListener('pointercancel', cancelled => {
                if (cancelled.pointerId === pointerId) clearProxyDrag();
            }, options);
            window.addEventListener('keydown', key => {
                if (key.key === 'Escape') clearProxyDrag();
            }, options);
            window.addEventListener('blur', clearProxyDrag, options);
        });
    }

    function bindProxyDrag(card, id, rule = null) {
        card.setAttribute('data-proxy-drag', '');
        card.addEventListener('dragstart', event => event.preventDefault());
        const grip = E('span', {class: 'kedrtm-drag-proxy', title: _('Перетащить прокси')}, proxyCard.symbol('drag'));
        const area = card.querySelector(rule === null ? '.kedrtm-method-top' : '.kedrtm-proxy-footer');
        area.appendChild(grip);
        bindCardDrag(card, id, rule, grip);
        return card;
    }

    function bindProxyDrop(target, accept, drop, chain = null) {
        proxyTargets.set(target, {accept, drop, chain});
    }

    bindProxyDrop(catalogCards, drag => drag.sortRules, (_id, drag) => dropRule(drag));

    function bindProxyGrid(grid, onReorder) {
        bindProxyDrop(grid, drag => drag.card.parentElement === grid, (_id, {card, order, moved}) => {
            if (!moved) return;
            const next = order[order.indexOf(card) + 1] || null;
            if (next === card.nextElementSibling) return;
            grid.insertBefore(card, next);
            onReorder(order.map(node => node.dataset.methodId));
        });
    }

    function decorateDot(dot, sources, proxy, unavailableReason) {
        const samples = proxySamples(proxy, sources);
        const attempts = samples.reduce((total, sample) => total + sample.attempts, 0);
        const failed = samples.reduce((total, sample) => total + sample.failed, 0);
        let tone = 'unknown', title = _('Мало данных по клиентским соединениям');
        if (unavailableReason || methods.some(method => method.id === proxy && method.enabled === false)) {
            tone = 'disabled';
            title = unavailableReason || _('Прокси выключен');
        } else if (attempts > 0) {
            const passed = attempts - failed;
            tone = passed === 0 ? 'bad' : failed > 0 ? 'partial' : 'good';
            title = (samples[0].stale ? _('Последние клиентские соединения · успешно %s/%s')
                : _('Клиентские соединения · успешно %s/%s')).format(passed, attempts);
            if (sources && samples.some(sample => sample.active)) title += ' · ' + _('Активный прокси');
        } else if (probeReadFailed) {
            title = _('Не удалось получить данные о клиентских соединениях');
        }
        dot.dataset.tone = tone;
        dot.setAttribute('aria-label', title);
        dot.title = title;
    }

    function proxySamples(proxy, sources) {
        const rows = sources ? sources.map(id => measurements[id]) : Object.values(measurements);
        const samples = rows.map(row => row?.[proxy]).filter(Boolean);
        const current = samples.filter(sample => !sample.stale);
        return current.length ? current : samples;
    }

    function latency(proxy, sources) {
        let total = 0, successes = 0;
        for (const sample of proxySamples(proxy, sources)) {
            if (!Number.isFinite(sample.latency_ms)) continue;
            const count = sample.attempts - sample.failed;
            total += sample.latency_ms * count;
            successes += count;
        }
        return successes > 0 ? Math.round(total / successes) : null;
    }

    function decorateRuleProxy(dot) {
        const {sources, delay, paused} = proxyMeasurements.get(dot);
        const id = dot.dataset.proxyStatus;
        decorateDot(dot, sources, id, paused ? _('Прокси выключен для этого правила') : null);
        const value = paused ? null : latency(id, sources);
        const gray = dot.dataset.tone === 'unknown' || dot.dataset.tone === 'disabled';
        if (delay) delay.textContent = value == null ? (gray ? '' : '—') : value + ' ' + _('мс');
    }

    async function pollProbes() {
        if (!catalogs.isConnected) return;
        if (catalogs.closest('[role=tabpanel]')?.style.display !== 'none') {
            try {
                const result = jobs.checked(await probeStatus());
                measurements = result.traffic || {};
                probeReadFailed = false;
            } catch {
                measurements = {};
                probeReadFailed = true;
            }
            for (const dot of catalogCards.querySelectorAll('[data-proxy-status]'))
                decorateRuleProxy(dot);
            onMeasurements?.();
        }
        if (catalogs.isConnected) setTimeout(pollProbes, 10000);
    }

    function chain(item) {
        const routes = protocols.map(protocol => current(item, protocol));
        const configured = routes.find(route => route.failover);
        const entries = [...new Set(routes.flatMap(assignedProxies))];
        return {entries, kill: !!configured?.kill_switch, configured: !!configured};
    }

    function chainRows(item, entries, kill) {
        return protocols.map(protocol => ({item, protocol, route: {
            ...current(item, protocol), method: entries[0] || 'direct', failover: entries, kill_switch: kill
        }}));
    }

    function distribution(group) {
        const cached = distributions.get(group.id);
        if (cached) return cached;
        const sources = group.sources.map(item => ({item, ...chain(item)}));
        const entries = [...new Set(sources.flatMap(source => source.entries))];
        const row = {group, sources, entries};
        distributions.set(group.id, row);
        if (sources.length < 2) return row;

        // A proxy shared by several sources belongs after all of its predecessors.
        const preceding = new Map(entries.map(id => [id, new Set()]));
        for (const source of sources) {
            for (let i = 1; i < source.entries.length; i++)
                preceding.get(source.entries[i]).add(source.entries[i - 1]);
        }
        const remaining = new Set(entries), ordered = [];
        while (remaining.size) {
            const next = [...remaining].find(id => [...preceding.get(id)].every(previous => !remaining.has(previous)));
            if (!next) return row;
            ordered.push(next);
            remaining.delete(next);
        }
        row.entries = ordered;
        return row;
    }

    function removeRule(group) {
        if (busy()) return;
        ui.showModal(_('Удалить правило из распределения?'), [E('p', {}, group.name),
            E('p', {}, active ? _('Настройки правила будут сняты после нажатия «Применить».') :
                _('Настройки правила будут сняты после нажатия «Сохранить».')),
            dialogActions(_('Удалить'), () => {
                if (busy()) return;
                removedRules.add(group.id);
                ui.hideModal();
                update(new Set([group.id]));
            })]);
    }

    function catalogCard({group, sources, entries}, previous) {
        const subscriptions = new Map();
        const oldSubscriptions = cardSubscriptions.get(previous);
        const routes = allRoutes(group);
        const routeUsesProxy = ({route}) => assignedProxies(route).some(id =>
            !route.disabled_methods?.includes(id) && methodsById.get(id)?.enabled !== false && !methodsById.get(id)?.module_disabled);
        const moduleInactive = entries.length > 0 && entries.every(id => methodsById.get(id)?.module_disabled);
        const allPaused = entries.length > 0 && !routes.some(routeUsesProxy);
        const direct = allPaused ? protocols : protocols.filter(protocol => {
            const rows = routes.filter(row => row.protocol === protocol);
            return rows.some(({route}) => route.disabled_methods?.length
                || assignedProxies(route).some(id => methodsById.get(id)?.module_disabled)) && !rows.some(routeUsesProxy);
        });
        const toggle = E('input', {type: 'checkbox', role: 'switch', 'aria-label': 'KillSwitch', 'data-rule-kill': group.id});
        const unsupported = entries.some(id => methods.find(method => method.id === id)?.kind === 'telegram_ws');
        toggle.disabled = unsupported;
        toggle.addEventListener('change', () => {
            if (busy() || unsupported) return;
            stage(sources.flatMap(({item, entries}) => chainRows(item, entries, toggle.checked)));
            if (!toggle.isConnected)
                catalogCards.querySelector(`[data-rule-kill="${CSS.escape(group.id)}"]`)?.focus({preventScroll: true});
        });
        const showChoice = !unsupported && routes.some(hasProxyChoice);
        const choiceRows = () => allRoutes(group).filter(hasProxyChoice);
        const mixed = E('option', {value: 'mixed', disabled: true}, _('Разные режимы'));
        const balance = E('select', {'aria-label': _('Выбор прокси'), title: _('Выбор прокси'), 'data-rule-balance': group.id}, [
            E('option', {value: 'auto'}, _('Авто')),
            E('option', {value: 'priority'}, _('По приоритету')),
            E('option', {value: 'distribution'}, _('По нагрузке'))
        ]);
        function refreshControls() {
            const sources = distribution(group).sources;
            toggle.checked = sources.every(source => source.kill);
            toggle.indeterminate = !toggle.checked && sources.some(source => source.kill);
            if (!showChoice) return;
            const modes = new Set(choiceRows().map(({route}) => route.balance_mode || 'auto'));
            if (modes.size > 1) {
                if (!mixed.parentNode) balance.prepend(mixed);
            } else {
                mixed.remove();
            }
            balance.value = modes.size > 1 ? 'mixed' : [...modes][0] || 'auto';
        }
        refreshControls();
        balance.addEventListener('change', () => {
            if (busy() || !showChoice) return;
            stage(choiceRows().map(row => ({...row, route: {...row.route,
                balance_mode: balance.value === 'auto' ? null : balance.value}})));
            if (!balance.isConnected)
                catalogCards.querySelector(`[data-rule-balance="${CSS.escape(group.id)}"]`)?.focus({preventScroll: true});
        });
        function moveProxy(id, index) {
            const next = [...entries];
            next.splice(next.indexOf(id), 1);
            next.splice(index, 0, id);
            stage(sources.flatMap(source => {
                const ordered = next.filter(value => source.entries.includes(value));
                return ordered.some((value, i) => value !== source.entries[i])
                    ? chainRows(source.item, ordered, chain(source.item).kill) : [];
            }));
        }

        const priorities = E('ol', {class: 'kedrtm-proxy-chain', 'aria-label': _('Порядок прокси')}, entries.map((id, index) => {
            const method = methodsById.get(id);
            const moduleDisabled = !!method?.module_disabled;
            const label = names.get(id) || id;
            const assigned = sources.filter(source => source.entries.includes(id));
            const ids = assigned.map(source => source.item.id);
            const proxyRoutes = routes.filter(({route}) => assignedProxies(route).includes(id));
            const enabled = moduleDisabled ? [] : proxyRoutes.filter(({route}) => !route.disabled_methods?.includes(id));
            const paused = enabled.length === 0;
            const useProxy = E('input', {type: 'checkbox', role: 'switch', 'data-rule-proxy-enabled': id,
                'aria-label': _('Использовать прокси в этом правиле') + ' · ' + label});
            useProxy.checked = enabled.length === proxyRoutes.length;
            useProxy.indeterminate = !paused && !useProxy.checked;
            useProxy.disabled = moduleDisabled;
            useProxy.addEventListener('change', () => {
                if (busy()) return;
                stage(proxyRoutes.map(row => {
                    const route = current(row.item, row.protocol);
                    const disabled_methods = new Set(route.disabled_methods || []);
                    if (useProxy.checked) disabled_methods.delete(id);
                    else disabled_methods.add(id);
                    return {...row, route: {...route, disabled_methods: [...disabled_methods]}};
                }));
                catalogCards.querySelector(`[data-catalog-chain="${CSS.escape(group.id)}"] [data-rule-proxy-enabled="${CSS.escape(id)}"]`)?.focus();
            });
            const localSwitch = E('label', {class: 'kedrtm-switch kedrtm-rule-proxy-switch',
                title: _('Использовать прокси в этом правиле')}, useProxy);
            const dot = E('span', {class: 'kedrtm-probe-dot', role: 'img', 'data-proxy-status': id});
            const zapret = method?.kind === 'zapret' && method.managed;
            const delay = zapret ? null : E('span', {class: 'kedrtm-proxy-latency', 'data-rule-proxy-latency': id,
                title: _('Среднее время до первого ответа в клиентских соединениях по этому правилу.')});
            const probeSources = [...new Set(enabled.map(({item}) => item.id))];
            proxyMeasurements.set(dot, {sources: probeSources, delay, paused});
            decorateRuleProxy(dot);
            const link = openJournal ? E('a', {href: '#kedrtm-errors?' + new URLSearchParams({catalog: ids[0], method: id}), draggable: 'false',
                title: _('Открыть журнал сбоев'), click: event => {
                    if (!event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
                        event.preventDefault();
                        const catalog = ids.reduce((first, next) => (measurements[next]?.[id]?.failed || 0) >
                            (measurements[first]?.[id]?.failed || 0) ? next : first);
                        openJournal({catalog, method: id, catalogName: group.name, proxyName: label});
                    }
                }}, label) : E('span', {}, label);
            const detach = proxyCard.button('detach', _('Отключить от правила'), () => {
                if (busy()) return;
                stage(assigned.flatMap(({item, entries, configured}) => configured ?
                    chainRows(item, entries.filter(value => value !== id), chain(item).kill) :
                    protocols.filter(protocol => current(item, protocol).method === id)
                        .map(protocol => {
                            const route = {...current(item, protocol), method: 'direct'};
                            if (hasOptions(route)) Object.assign(route, {failover: [], kill_switch: false});
                            return {item, protocol, route};
                        })));
            });
            let servers = null;
            if (method?.kind === 'vless_subscription') {
                const key = JSON.stringify([probeSources, paused]);
                const old = oldSubscriptions?.get(id);
                servers = old?.key === key ? old.servers : proxyCard.subscription(method, (server, nodeId) => {
                    const nodeDot = E('span', {class: 'kedrtm-probe-dot', role: 'img', 'data-proxy-status': nodeId});
                    const nodeDelay = E('small', {class: 'kedrtm-proxy-latency', title: delay.title});
                    proxyMeasurements.set(nodeDot, {sources: probeSources, delay: nodeDelay, paused: paused || !server.enabled});
                    decorateRuleProxy(nodeDot);
                    return {dot: nodeDot, ruleLatency: nodeDelay};
                }, onSubscriptionOpen);
                if (old?.servers.open && old.servers !== servers) servers.open = true;
                subscriptions.set(id, {key, servers});
            }
            let footer = delay;
            if (zapret) {
                const tcp = proxyRoutes.filter(row => row.protocol === 'tcp');
                const values = [...new Set(tcp.map(({route}) => route.zapret_strategies?.[id] || null))];
                const mixed = values.length > 1;
                const strategy = mixed ? null : values[0];
                const catalogs = [...new Set(tcp.map(({item}) => item.id))].sort();
                const title = strategy ? _('Выбрано: %s').format(benchmark.label(strategy))
                    : mixed ? _('В источниках выбраны разные пресеты') : _('Подобрать стратегию для правила');
                footer = button(_('Подобрать'), () => {
                    if (busy() || !catalogs.length) return;
                    benchmark.open({method, ruleName: group.name, catalogs, strategy, mixed,
                        applyLabel: active ? _('Применить') : _('Сохранить'),
                        onSelect(preset, revision = data.revision) {
                            if (busy() || revision !== data.revision) return false;
                            stage(tcp.map(({item, protocol}) => {
                                const route = current(item, protocol);
                                const overrides = {...route.zapret_strategies};
                                if (preset) overrides[id] = preset;
                                else delete overrides[id];
                                return {item, protocol, route: {...route, zapret_strategies: overrides}};
                            }));
                            return true;
                        }});
                }, {disabled: !catalogs.length, class: 'btn kedrtm-rule-benchmark-button',
                    title: catalogs.length ? title : _('Запрет должен быть назначен для TCP'),
                    'aria-label': _('Подобрать стратегию для %s').format(group.name), 'data-benchmark': 'open'});
            }
            const tile = proxyCard.render(method, {name: link, dot, latency: footer, toggle: localSwitch, detach, children: servers});
            tile.dataset.proxyId = id;
            if (label.length > 24) tile.classList.add('kedrtm-proxy-wide');
            if (moduleDisabled) {
                if (!moduleInactive) tile.dataset.moduleInactive = 'true';
                tile.inert = true;
                return tile;
            }
            if (unsupported || !assigned.some(source => source.entries.length > 1) || !isProxyAssignable(id)) return tile;
            bindProxyDrag(tile, id, group.id);
            link.setAttribute('aria-keyshortcuts', 'Alt+ArrowUp Alt+ArrowDown');
            link.addEventListener('keydown', event => {
                if (busy() || !event.altKey || !['ArrowUp', 'ArrowDown'].includes(event.key)) return;
                event.preventDefault();
                const target = index + (event.key === 'ArrowUp' ? -1 : 1);
                if (target < 0 || target >= entries.length) return;
                moveProxy(id, target);
                catalogCards.querySelector(`[data-catalog-chain="${CSS.escape(group.id)}"] [data-proxy-id="${CSS.escape(id)}"] a`)?.focus();
            });
            return tile;
        }));
        bindProxyDrop(priorities, proxy => proxy.rule === group.id, (id, drag) => {
            const position = drag.order.indexOf(drag.card);
            if (position !== entries.indexOf(id)) moveProxy(id, position);
        });
        const settings = proxyCard.button('settings', _('Настройки правила'), () => advanced(group, allRoutes(group)), 'kedrtm-rule-settings');
        const remove = proxyCard.button('detach', _('Удалить правило из распределения'), () => removeRule(group), 'kedrtm-remove-rule');
        const grab = E('div', {class: 'kedrtm-drag-rule', draggable: 'true', title: _('Перетащить правило')},
            proxyCard.symbol('drag'));
        const card = E('section', {class: 'cbi-section kedrtm-chain-card', 'data-catalog-chain': group.id}, [
            E('div', {class: 'kedrtm-chain-header'}, [E('h4', {}, [icons.rule(display.primary(group)), E('span', {}, group.name)]),
                E('div', {class: 'kedrtm-chain-tools'}, [E('label', {class: 'kedrtm-switch'}, ['KillSwitch', toggle]),
                    ...(showChoice ? [E('span', {class: 'kedrtm-chain-balance'}, balance)] : [])])]),
            priorities,
            ...(unsupported ? [E('p', {class: 'kedrtm-chain-status'}, _('Telegram WS использует прежнее назначение'))] : []),
            E('div', {class: 'kedrtm-chain-footer'}, [
                direct.length ? E('span', {class: 'kedrtm-chain-direct', 'data-rule-direct': direct.join(' ')},
                    direct.length === protocols.length ? 'DIRECT' : direct[0].toUpperCase() + ' · DIRECT') : '',
                E('div', {class: 'kedrtm-chain-tools'}, [settings, remove])]),
            grab
        ]);
        ruleControls.set(card, {group, refreshControls});
        if (subscriptions.size) cardSubscriptions.set(card, subscriptions);
        if (moduleInactive) {
            card.dataset.moduleInactive = 'true';
            card.inert = true;
        }
        grab.addEventListener('dragstart', event => {
            if (draggedProxy || busy() || !event.dataTransfer) { event.preventDefault(); return; }
            draggedRule = {id: group.id, card, order: [...catalogCards.querySelectorAll('[data-catalog-chain]')]};
            event.dataTransfer.setData(ruleDragType, group.id);
            event.dataTransfer.effectAllowed = 'move';
            const rect = card.getBoundingClientRect();
            event.dataTransfer.setDragImage(card, event.clientX - rect.left, event.clientY - rect.top);
            card.classList.add('kedrtm-sorting');
            catalogCards.classList.add('kedrtm-rule-drag-active');
        });
        grab.addEventListener('dragend', () => {
            if (draggedRule?.card === card) clearRuleDrag();
        });
        bindCardDrag(card, group.id, null, grab, true);
        bindProxyDrop(card, proxy => !unsupported && !proxy.rule && isProxyAssignable(proxy.id) &&
            !entries.includes(proxy.id) && sources.every(source => source.entries.length < 8),
        (proxy, _drag, position = entries.length) => {
            const after = new Set(entries.slice(position));
            stage(sources.flatMap(({item, entries}) => {
                const next = [...entries];
                const anchor = next.findIndex(id => after.has(id));
                next.splice(anchor < 0 ? next.length : anchor, 0, proxy);
                return chainRows(item, next, chain(item).kill);
            }));
        }, priorities);
        return card;
    }

    function visible(group) {
        if (removedRules.has(group.id)) return false;
        return openedRules.has(group.id) || group.sources.some(item => item.customized && !item.distribution_hidden || protocols.some(protocol => {
            const route = item[protocol];
            return drafts.has(item.id + ':' + protocol) ||
                route?.explicit && (!route.failover || route.failover.length || hasOptions(route));
        }));
    }

    function pickRule() {
        const available = groups.filter(group => !visible(group));
        const search = E('input', {
            type: 'search', class: 'kedrtm-rule-picker-search', 'data-pick-rule-search': 'true',
            'aria-label': _('Поиск правила'), placeholder: _('Название правила')
        });
        const list = E('div', {class: 'kedrtm-rule-picker'});
        const empty = E('p', {role: 'status'}, available.length ? _('Правила не найдены.') : _('Все существующие правила уже добавлены.'));
        const collections = display.collections(available);
        const choose = group => button([icons.rule(display.primary(group)), group.name], () => {
            if (busy()) return;
            if (!removedRules.delete(group.id)) {
                openedRules.add(group.id);
            }
            if (!matchesDistribution(distribution(group), searchTerms(distributionSearch.value))) {
                distributionSearch.value = '';
                proxyFilter.value = '';
            }
            ui.hideModal();
            update(new Set([group.id]));
            catalogCards.querySelector(`[data-catalog-chain="${CSS.escape(group.id)}"] .kedrtm-rule-settings`)?.focus();
        }, {'data-pick-rule': group.id});
        function showMatches() {
            const terms = searchTerms(search.value);
            const matches = [];
            for (const [name, groups] of collections) {
                const choices = terms.length ? groups.filter(group => matchesSearch(group.name, terms)) : groups;
                if (choices.length) matches.push({name, choices});
            }
            const eager = terms.length && matches.reduce((count, {choices}) => count + choices.length, 0) <= 24;
            const pending = new Map();
            let frame = null;
            function schedule() {
                if (frame === null && pending.size) frame = requestAnimationFrame(renderBatch);
            }
            function renderBatch() {
                frame = null;
                const section = [...pending.keys()].find(node => node.open && node.isConnected);
                if (!section) return;
                const batch = pending.get(section);
                batch.next = proxyCard.appendRows(batch.rows, batch.choices, batch.next, choose);
                if (batch.next === batch.choices.length) {
                    batch.loading.hidden = true;
                    pending.delete(section);
                }
                schedule();
            }
            const matching = matches.map(({name, choices}) => {
                const rows = E('div', {class: 'kedrtm-rule-choices'}, eager ? choices.map(choose) : []);
                const section = E('details', {class: 'kedrtm-rule-collection'}, [
                    E('summary', {}, display.collectionLabel(name)), rows
                ]);
                section.open = !!terms.length;
                if (!eager) {
                    const loading = E('progress', {'aria-label': _('Загрузка правил')});
                    section.insertBefore(loading, rows);
                    pending.set(section, {rows, choices, loading, next: 0});
                    section.addEventListener('toggle', () => {
                        if (section.open && pending.has(section)) schedule();
                    });
                }
                return section;
            });
            list.replaceChildren(...matching);
            list.scrollTop = 0;
            list.hidden = !matching.length;
            empty.hidden = !!matching.length;
            if (terms.length) schedule();
        }
        search.addEventListener('input', showMatches);
        showMatches();
        const actions = [button(_('Отмена'), () => ui.hideModal())];
        if (openNewRule) actions.push(button(_('Создать правило'), openNewRule, {class: 'btn cbi-button-action'}));
        ui.showModal(_('Добавить правило'), [
            ...(available.length ? [search, list] : []), empty,
            E('div', {class: 'kedrtm-form-actions'}, actions)
        ]);
        if (available.length) search.focus();
    }

    function matchesDistribution({group, entries}, terms) {
        const proxy = proxyFilter.value;
        return (!proxy || entries.includes(proxy)) &&
            matchesSearch(group.name, terms);
    }

    const addRule = button([proxyCard.symbol('add'), E('span', {}, _('Добавить правило'))], pickRule,
        {class: 'btn kedrtm-add-rule', 'data-add-rule': 'true'});

    function drawCatalogs(changed, rebuild = changed) {
        if (draggedRule) clearRuleDrag();
        if (draggedProxy) clearProxyDrag();
        const terms = searchTerms(distributionSearch.value);
        if (changed?.size && !rebuild.size) {
            const views = [...changed].map(id =>
                ruleControls.get(catalogCards.querySelector(`[data-catalog-chain="${CSS.escape(id)}"]`)));
            if (views.every(view => view && visible(view.group) && matchesDistribution(distribution(view.group), terms))) {
                for (const view of views) view.refreshControls();
                return;
            }
        }
        const shown = new Map(groups.filter(visible).map(group => [group.id, group]));
        const rows = ruleOrder.filter(id => shown.has(id)).map(id => distribution(shown.get(id)))
            .filter(row => matchesDistribution(row, terms));
        addRule.disabled = busy();
        const previous = new Map([...catalogCards.children].map(card => [card.dataset.catalogChain, card]));
        const cards = rows.map(row => {
            const old = previous.get(row.group.id);
            return old && changed && !changed.has(row.group.id) ? old : catalogCard(row, old);
        });
        if (!cards.length && (terms.length || proxyFilter.value))
            cards.push(E('p', {class: 'kedrtm-distribution-empty', role: 'status'}, _('Распределения не найдены.')));
        cards.push(addRule);
        if (!changed) {
            catalogCards.replaceChildren(...cards);
            return;
        }
        const keep = new Set(cards);
        for (const card of [...catalogCards.children]) {
            if (!keep.has(card)) card.remove();
        }
        cards.forEach((card, index) => {
            const current = catalogCards.children[index];
            if (current !== card) catalogCards.insertBefore(card, current || null);
        });
    }

    function saveRoutes() {
        if (busy() || (!dirty() && !savedPending)) return;
        const changes = operations();
        if (exceptions?.dirty()) changes.push({operation: 'system_exceptions', devices: exceptions.devices()});
        const reordered = orderChanged();
        if (!changes.length && !reordered) return observer.start('apply', {}, data.revision, true);
        const rules = [...new Set(changes.map(edit => edit.catalog).filter(Boolean))];
        const args = {operations: changes};
        if (reordered) {
            const byId = new Map(groups.map(group => [group.id, group.sources.map(item => item.id)]));
            args.rule_order = ruleOrder.flatMap(id => byId.get(id));
        } else if (!exceptions?.dirty() && rules.every(id => catalogRevisions.get(id)))
            args.expected = Object.fromEntries(rules.map(id => [id, catalogRevisions.get(id)]));
        return observer.start('assign', args, data.revision, active);
    }

    const apply = button(active ? _('Применить') : _('Сохранить'), saveRoutes,
        {class: 'btn cbi-button-action', 'data-save-routes': 'true', disabled: !savedPending,
            ...(active ? {title: _('При применении соединения могут переподключиться.')} : {})});
    const reset = button(_('Сбросить'), () => {
        const changed = new Set(removedRules);
        const rebuild = new Set(removedRules);
        for (const draft of drafts.values()) {
            const {item, protocol} = draft;
            const id = groupByCatalog.get(item.id);
            changed.add(id);
            if (!sameRouteFields(draft, item[protocol], routeLayoutFields)) rebuild.add(id);
        }
        for (const catalog of fakeipDrafts.keys()) {
            const id = groupByCatalog.get(catalog);
            changed.add(id);
            rebuild.add(id);
        }
        exceptions?.reset();
        drafts.clear();
        fakeipDrafts.clear();
        removedRules.clear();
        ruleOrder = savedOrder.slice();
        update(changed, rebuild);
    },
        {'data-reset-routes': 'true', disabled: true});
    reset.hidden = true;
    const controls = E('div', {class: 'kedrtm-routing-controls', role: 'group', 'aria-label': _('Изменения маршрутизации')},
        [apply, reset]);
    controls.hidden = !savedPending;
    const progressStatus = E('span', {role: 'status'});
    const progressNode = E('div', {class: 'kedrtm-routing-progress', 'data-routing-save-progress': 'true', hidden: true}, [
        progressStatus, E('progress', {'aria-label': _('Сохранение маршрутизации')})
    ]);
    const inlineProgress = {node: progressNode, status: progressStatus, onVisibility: onSaveProgress};
    const actions = E('div', {class: 'kedrtm-routing-actions'}, [controls, progressNode]);
    const firstStart = data.backend_mode === 'own' ?
        activation.render({lock(value) { activationBusy = value; updateBusy(); }, done: () => reload()}) : E('div');
    return {actions, firstStart, exceptions: exceptions?.node, forMethod, bindDrop, bindProxyDrag, bindProxyGrid, catalogs, drawCatalogs,
        async refreshVpn() {
            if (!exceptions || busy() || !dirty()) return;
            const reply = jobs.checked(await readVpn());
            if (!busy() && reply.system_proxy_supported && !reply.module_disabled)
                exceptions.syncUsers(reply.users || []);
        },
        refreshSubscription(id, revision) {
            if (!busy() && !dirty()) return observer.start('subscription_refresh', {id}, revision, false);
        },
        removeMethod(id, revision) {
            if (!busy() && !dirty()) return observer.start('method_remove', {id}, revision, active);
        },
        stopMethod(id, revision) {
            if (!busy() && !dirty()) return observer.start('method_stop', {id}, revision, active);
        },
        decorateProxyStatus(dot, proxy, unavailableReason) { decorateDot(dot, null, proxy, unavailableReason); }, resume() {
        observer.resume();
        if (active && (data.categories || []).some(item => protocols.some(protocol => {
            const route = item[protocol];
            return route?.explicit && (route.failover ? route.failover.length > 0 : route.method !== 'direct');
        })))
            setTimeout(pollProbes, 0);
    }};
}

return baseclass.extend({load: () => read().then(jobs.checked), create});
