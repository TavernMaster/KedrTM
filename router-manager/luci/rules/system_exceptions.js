'use strict';
'require baseclass';
'require rpc';

const action = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'vpn_action', params: ['action', 'value']});

function payload(id, system_proxy) {
    return JSON.stringify({id, system_proxy});
}

function choices(methods, assigned) {
    const list = methods.filter(method => method.id !== 'direct' && !['zapret', 'telegram_ws'].includes(method.kind))
        .map(method => ({id: method.id, name: method.label || method.id,
            disabled: method.enabled === false || !!method.module_disabled}));
    for (const route of assigned) {
        if (route && !list.some(proxy => proxy.id === route.method))
            list.push({id: route.method, name: route.method, disabled: true});
    }
    return list;
}

function option(proxy) {
    return E('option', {value: proxy.id}, proxy.name + (proxy.disabled ? ' · ' + _('недоступен') : ''));
}

// Keep native keyboard and touch selection while allowing long names to wrap.
function picker(select) {
    const value = E('span', {'aria-hidden': 'true'});
    const sync = () => { value.textContent = select.selectedOptions[0]?.textContent || _('Нет доступных прокси'); };
    select.addEventListener('change', sync);
    sync();
    return {node: E('span', {class: 'kedrtm-system-picker'}, [value, select]), sync};
}

function checkbox(label) {
    return E('input', {type: 'checkbox', 'aria-label': label});
}

function ignoreRules(name) {
    const label = _('Игнорировать правила');
    const input = checkbox(label + ' · ' + name);
    return {input, node: E('label', {class: 'kedrtm-system-ignore'}, [input, label])};
}

function hint() {
    return E('small', {class: 'kedrtm-system-hint'},
        _('По умолчанию прокси заменяет только DIRECT. С галочкой «Игнорировать правила» весь интернет-трафик идёт через него.'));
}

function userEditor(user, methods, controls, save) {
    const current = user.system_proxy;
    const proxies = choices(methods, [current]);
    const select = E('select', {name: 'system_proxy', 'aria-label': _('Системное исключение') + ' · ' + user.name},
        [E('option', {value: ''}, _('Без исключения')), ...proxies.map(proxy => {
            const node = option(proxy);
            node.disabled = proxy.disabled;
            return node;
        })]);
    const ignore = ignoreRules(user.name);
    const choice = picker(select);
    const restore = () => {
        select.value = current?.method || '';
        choice.sync();
        ignore.input.checked = !!current?.ignore_rules;
    };
    restore();
    const update = async () => {
        const route = select.value ? {method: select.value, ignore_rules: ignore.input.checked} : null;
        if (!await save(payload(user.id, route))) restore();
    };
    controls.push(select);
    select.addEventListener('change', update);
    ignore.input.addEventListener('change', update);
    if (current && !proxies.find(proxy => proxy.id === current.method)?.disabled) controls.push(ignore.input);
    else ignore.input.disabled = true;
    return E('div', {class: 'kedrtm-system-user'}, [
        E('label', {}, [E('span', {}, _('Системное исключение')), choice.node]), ignore.node]);
}

function create(data, changed, saving) {
    const saved = data.system_exceptions || {};
    const devices = new Map((data.devices || []).map(device => [device.ip, device.label || device.ip]));
    for (const ip of Object.keys(saved)) if (!devices.has(ip)) devices.set(ip, ip);
    const users = data.vpn_users || [];
    const clients = [
        ...[...devices].map(([ip, name]) => ({ip, name, route: saved[ip]})),
        ...users.map(user => ({id: user.id, name: user.name, route: user.system_proxy}))
    ];
    const proxies = choices(data.methods || [], clients.map(client => client.route));
    const selected = E('select', {'aria-label': _('Прокси для системного исключения')}, proxies.map(option));
    const choice = picker(selected);
    const count = E('span', {class: 'kedrtm-system-count'});
    const rows = E('div', {class: 'kedrtm-system-list'});
    const feedback = E('div', {class: 'kedrtm-system-feedback', role: 'status'});
    const details = E('details', {class: 'cbi-section kedrtm-system-card'}, [
        E('summary', {}, [E('strong', {}, _('Перенаправлять весь трафик через один прокси')), count]),
        E('div', {class: 'kedrtm-system-body'}, [
            E('label', {class: 'kedrtm-system-select'}, [E('span', {}, _('Прокси')), choice.node]),
            hint(), feedback, rows])
    ]);
    const node = E('section', {class: 'kedrtm-system', 'aria-labelledby': 'kedrtm-system-heading'}, [
        E('header', {class: 'kedrtm-section-header'}, [E('h3', {id: 'kedrtm-system-heading'}, _('Системные исключения'))]),
        details
    ]);
    function counts() {
        count.textContent = String(clients.filter(client => client.route).length);
        proxies.forEach((proxy, index) => {
            const total = clients.filter(client => client.route?.method === proxy.id).length;
            const entry = selected.options[index];
            entry.textContent = proxy.name + (proxy.disabled ? ' · ' + _('недоступен') : '') + (total ? ' (' + total + ')' : '');
            entry.disabled = proxy.disabled && !total;
        });
        choice.sync();
    }
    selected.value = clients.find(client => client.route)?.route.method || proxies.find(proxy => !proxy.disabled)?.id || '';
    function render() {
        counts();
        const proxy = proxies.find(item => item.id === selected.value);
        selected.disabled = !proxy;
        if (!proxy || !clients.length) {
            rows.replaceChildren(E('small', {}, !proxy ? _('Добавьте и включите прокси на этой странице.') :
                _('Здесь появятся устройства локальной сети и пользователи VPN.')));
            return;
        }
        const entries = [];
        for (const client of clients) {
            const {ip, name, id} = client;
            const control = checkbox(name + ' · ' + (ip || 'VPN'));
            const ignore = ignoreRules(name);
            const other = E('small');
            const row = E('div', {class: 'kedrtm-system-row'}, [
                E('label', {class: 'kedrtm-system-client'}, [control, E('span', {}, [
                    E('strong', {}, name), E('small', {}, ip ? ip === name ? 'LAN' : ip : 'VPN'), other])]),
                ignore.node
            ]);
            function sync() {
                const route = client.route;
                control.checked = route?.method === proxy.id;
                control.disabled = proxy.disabled && !control.checked;
                ignore.input.disabled = proxy.disabled || !control.checked;
                ignore.input.checked = control.checked && route.ignore_rules;
                other.textContent = route && !control.checked ?
                    ' · ' + (proxies.find(item => item.id === route.method)?.name || route.method) : '';
            }
            async function update() {
                const next = control.checked ? {method: proxy.id, ignore_rules: ignore.input.checked} : null;
                if (id) {
                    saving(true);
                    feedback.textContent = _('Сохранение настроек VPN…');
                    try {
                        const reply = await action('user_proxy', payload(id, next));
                        const user = reply?.users?.find(user => user.id === id);
                        if (!user || reply.error) throw new Error(reply?.error || _('Не удалось сохранить исключение VPN.'));
                        client.route = user.system_proxy;
                        feedback.textContent = '';
                    } catch (error) {
                        feedback.textContent = String(error.message || error);
                    } finally {
                        saving(false);
                    }
                } else {
                    client.route = next;
                    changed();
                }
                sync();
                counts();
            }
            control.addEventListener('change', update);
            ignore.input.addEventListener('change', update);
            sync();
            entries.push(row);
        }
        rows.replaceChildren(...entries);
    }
    selected.addEventListener('change', render);
    if (users.length) rows.before(E('small', {class: 'kedrtm-system-hint'},
        _('Настройки VPN сохраняются сразу. Изменения для устройств LAN сохраняются вместе с правилами.')));
    render();
    return {
        node,
        dirty: () => clients.some(({ip, route}) => ip && (saved[ip]?.method !== route?.method ||
            saved[ip]?.ignore_rules !== route?.ignore_rules)),
        syncUsers(users) {
            clients.splice(devices.size, clients.length, ...users.map(user =>
                ({id: user.id, name: user.name, route: user.system_proxy})));
            render();
        },
        devices: () => Object.fromEntries(clients.filter(client => client.ip && client.route)
            .map(client => [client.ip, client.route])),
        reset() {
            for (const client of clients) if (client.ip) client.route = saved[client.ip];
            render();
        }
    };
}

return baseclass.extend({create, userEditor, hint});
