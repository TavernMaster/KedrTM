'use strict';
'require baseclass';
'require routermanager.rule_icons_v7 as icons';
'require routermanager.core_proxy_fields_v1 as coreProxy';

const kinds = {amnezia: 'AmneziaWG', warp: 'WARP', zapret: 'zapret', telegram_ws: 'Telegram WS', ...coreProxy.labels};
const actionIcons = {
    stop: 'M6 6h12v12H6z',
    start: 'M8 5l12 7-12 7z',
    restart: 'M20 4v6h-6m6 0a8 8 0 1 0-1 7',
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

function render(kind, {name, dot, detail, actions, latency, toggle, detach}) {
    const compact = !!toggle;
    const icon = kind === 'vless' ? E('img', {class: 'kedrtm-item-icon kedrtm-vless-logo',
        src: L.resource('routermanager/assets/vless_v2.svg'), alt: '', width: '20', height: '19'}) :
        icons.proxy(kind);
    const heading = E('div', {class: 'kedrtm-method-heading'}, E('h4', {}, [icon, name, dot]));
    const badge = !compact && Object.hasOwn(kinds, kind) ? E('span', {class: 'kedrtm-kind'}, kinds[kind]) : null;
    return E(compact ? 'li' : 'section', {class: 'cbi-section kedrtm-method-card' + (compact ? ' kedrtm-method-card-compact' : '')}, [
        E('div', {class: 'kedrtm-method-top'}, [heading, compact ? toggle : badge]),
        ...(detail ? [E('p', {class: 'kedrtm-method-state'}, detail)] : []),
        E('div', {class: 'kedrtm-proxy-footer'}, [latency,
            compact ? detach : E('div', {class: 'kedrtm-card-actions'}, actions)])
    ]);
}

return baseclass.extend({render, button, symbol});
