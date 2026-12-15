'use strict';
'require baseclass';
'require routermanager.rule_icons_v12 as icons';
'require routermanager.core_proxy_fields_v1 as coreProxy';

const kinds = {amnezia: 'AmneziaWG', warp: 'WARP', zapret: 'zapret', telegram_ws: 'Telegram WS', ...coreProxy.labels};
const actionIcons = {
    stop: 'M6 6h12v12H6z',
    start: 'M8 5l12 7-12 7z',
    refresh: 'M20 4v6h-6m6 0a8 8 0 1 0-1 7',
    edit: 'M4 20l4-1L20 7l-3-3L5 16zM14.5 6.5l3 3',
    remove: 'M4 7h16M10 7V4h4v3M6 7l1 13h10l1-13M10 10v7m4-7v7',
    detach: 'M6 6l12 12M18 6 6 18',
    drag: 'M9 5h.01M15 5h.01M9 12h.01M15 12h.01M9 19h.01M15 19h.01',
    add: 'M12 4v16M4 12h16',
    settings: 'M10 3h4l.6 2.4 1.5.9 2.4-.7 2 3.5-1.8 1.7v2.4l1.8 1.7-2 3.5-2.4-.7-1.5.9L14 21h-4l-.6-2.4-1.5-.9-2.4.7-2-3.5 1.8-1.7v-2.4L3.5 9.1l2-3.5 2.4.7 1.5-.9zM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0z'
};

function symbol(icon) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    const path = document.createElementNS(ns, 'path');
    for (const [name, value] of Object.entries({viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
        'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true'}))
        svg.setAttribute(name, value);
    path.setAttribute('d', actionIcons[icon]);
    svg.appendChild(path);
    return svg;
}

function button(icon, label, click, style = '') {
    return E('button', {class: 'btn kedrtm-method-icon ' + style, type: 'button', title: label,
        'aria-label': label, 'data-method-action': icon, click}, symbol(icon));
}

function render(method, {name, icon, dot, detail, actions, latency, toggle, detach, children}) {
    const compact = !!toggle;
    const kind = method?.kind;
    const subscription = kind === 'vless_subscription';
    const heading = E('div', {class: 'kedrtm-method-heading'}, E('h4', {}, [icon || icons.proxy(method), name, dot]));
    const label = subscription ? _('VLESS-подписка') : kinds[kind];
    const badge = !compact && label ? E('span', {class: 'kedrtm-kind'}, label) : null;
    const footer = E('div', {class: 'kedrtm-proxy-footer'}, [...(latency ? [latency] : []),
        compact ? detach : E('div', {class: 'kedrtm-card-actions'}, actions)]);
    const body = children && !compact ?
        [E('div', {class: 'kedrtm-subscription-controls'}, [children, footer])] : [...(children ? [children] : []), footer];
    const classes = 'cbi-section kedrtm-method-card' + (compact ? ' kedrtm-method-card-compact' : '') +
        (subscription ? ' kedrtm-proxy-wide' : '');
    return E(compact ? 'li' : 'section', {class: classes}, [
        E('div', {class: 'kedrtm-method-top'}, [heading, ...(compact ? [toggle] : badge ? [badge] : [])]),
        ...(detail ? [E('p', {class: 'kedrtm-method-state'}, detail)] : []),
        ...body
    ]);
}

function appendRows(list, items, next, row) {
    const batch = document.createDocumentFragment();
    const end = Math.min(next + 24, items.length);
    const deadline = performance.now() + 6;
    while (next < end) {
        batch.appendChild(row(items[next], next));
        next++;
        if (performance.now() >= deadline) break;
    }
    list.appendChild(batch);
    return next;
}

function subscription(proxy, row, onOpen) {
    if (!proxy.subscription) return E('p', {class: 'kedrtm-method-state'}, _('Не удалось загрузить серверы подписки.'));
    const {servers, skipped} = proxy.subscription;
    const active = servers.filter(server => server.enabled).length;
    const list = E('ul', {class: 'kedrtm-subscription-servers'});
    const loading = E('progress', {'aria-label': _('Загрузка серверов подписки'),
        'data-subscription-loading': 'true'});
    loading.hidden = servers.length === 0;
    const details = E('details', {class: 'kedrtm-subscription', 'data-subscription': proxy.id}, [
        E('summary', {}, _('Серверы') + ' · ' + active + '/' + servers.length),
        loading, list, skipped ? E('small', {}, _('Пропущено неподдерживаемых записей') + ' · ' + skipped) : ''
    ]);
    let next = 0, frame = null;
    function renderBatch() {
        frame = null;
        if (!details.open || !details.isConnected) return;
        next = appendRows(list, servers, next, server => {
            const id = proxy.id + '--' + server.id;
            const endpoint = (server.server.includes(':') ? '[' + server.server + ']' : server.server) + ':' + server.port;
            const {dot, ruleLatency} = row(server, id);
            return E('li', {class: 'kedrtm-subscription-server', 'data-subscription-server': server.id}, [
                E('div', {class: 'kedrtm-subscription-server-title'}, [dot, E('strong', {}, server.label)]),
                E('small', {class: 'kedrtm-subscription-endpoint'}, endpoint + ' · ' + server.transport),
                E('div', {class: 'kedrtm-subscription-measurements'}, [
                    E('span', {}, ['ICMP · ', E('small', {class: 'kedrtm-proxy-latency', 'data-subscription-ping': id,
                        title: _('Пинг до сервера прокси (ICMP)')}, '—')]),
                    ...(ruleLatency ? [E('span', {}, [_('По правилу') + ' · ', ruleLatency])] : []),
                    ...(server.enabled ? [] : [E('small', {}, _('Выключен'))])
                ])
            ]);
        });
        loading.hidden = next === servers.length;
        if (loading.hidden) onOpen?.();
        else frame = requestAnimationFrame(renderBatch);
    }
    details.addEventListener('toggle', () => {
        if (details.open) {
            if (frame === null) renderBatch();
        } else if (frame !== null) {
            cancelAnimationFrame(frame);
            frame = null;
        }
    });
    return details;
}

return baseclass.extend({render, button, symbol, subscription, appendRows});
