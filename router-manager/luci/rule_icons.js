'use strict';
'require baseclass';
'require rpc';
'require routermanager.service_logos_v3 as services';

const readIcon = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'rule_icon', params: ['id']});
const customIcons = new Map();
const pngPrefix = 'data:image/png;base64,';

const shapes = {
    proxy: 'M4 7h15m-3-3 3 3-3 3M20 17H5m3-3-3 3 3 3',
    category: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
    rule: 'M6 3h8l4 4v14H6zM14 3v5h4M9 12h6m-6 4h6'
};

const proxyLogos = {amnezia: 'amnezia', warp: 'cloudflare', telegram_ws: 'telegram', zapret: 'zapret'};
const ruleLogos = {
    youtubezapretlocaldomainsruleset: 'youtube', youtubezapretuserdomainsruleset: 'youtube',
    telegramcaptureextra: 'telegram', twitter: 'x', xtwitter: 'x', googleai: 'google', cloudfront: 'amazonaws',
    bing: 'microsoftbing', appleintelligence: 'apple', appletvplus: 'appletv', snap: 'snapchat',
    npmjs: 'npm', nodejs: 'nodedotjs', golang: 'go', grafanalabs: 'grafana', amazon: 'amazonaws',
    blizzard: 'battledotnet', gog: 'gogdotcom', riot: 'riotgames', rockstar: 'rockstargames',
    onedrive: 'microsoftonedrive', dw: 'deutschewelle', wikimedia: 'wikimediafoundation', archive: 'internetarchive',
    valorantvoice: 'valorant', aws: 'amazonaws', nytimes: 'newyorktimes', mistral: 'mistralai',
    duckai: 'duckduckgo', cloudflaregateway: 'cloudflare'
};

function slug(value) {
    return (value || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

function service(item) {
    const id = slug(item?.id?.replace(/^catalog_(?:ai_)?/i, ''));
    const label = slug(item?.label?.split(/\s+\/\s+/).at(-1));
    for (const key of [id, label]) {
        const brand = Object.hasOwn(ruleLogos, key) ? ruleLogos[key] : key;
        if (Object.hasOwn(services.logos, brand)) return brand;
    }
    return null;
}

const ns = 'http://www.w3.org/2000/svg';
let zapretIconCount = 0;

function zapretPaths(glyph) {
    const id = 'kedrtm-zapret-gradient-' + (++zapretIconCount);
    const defs = document.createElementNS(ns, 'defs');
    const gradient = document.createElementNS(ns, 'linearGradient');
    for (const [key, value] of Object.entries({id, x1: '0%', y1: '0%', x2: '100%', y2: '100%'}))
        gradient.setAttribute(key, value);
    for (const [offset, color] of [['0%', '#0099FF'], ['100%', '#0078D4']]) {
        const stop = document.createElementNS(ns, 'stop');
        stop.setAttribute('offset', offset);
        stop.setAttribute('stop-color', color);
        gradient.appendChild(stop);
    }
    defs.appendChild(gradient);
    glyph.appendChild(defs);
    return [
        {d: 'M16 2 L28 6 L28 16 C28 24 16 30 16 30 C16 30 4 24 4 16 L4 6 Z', fill: 'url(#' + id + ')'},
        {d: 'M9 9 L22 9 L22 11 L12 21 L23 21 L23 23 L9 23 L9 21 L19 11 L9 11 Z', fill: 'white'}
    ];
}

function svg(symbol, brand) {
    const glyph = document.createElementNS(ns, 'svg');
    const logo = brand && services.logos[brand];
    const zapret = brand === 'zapret';
    const viewBox = zapret ? '0 0 32 32' : logo?.viewBox || '0 0 24 24';
    for (const [key, value] of Object.entries({class: 'kedrtm-item-icon', viewBox,
        width: '20', height: '20', 'aria-hidden': 'true', focusable: 'false'}))
        glyph.setAttribute(key, value);
    if (logo || zapret) glyph.dataset.serviceLogo = brand;
    const parts = zapret ? zapretPaths(glyph) : logo?.paths || [{d: symbol, fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6',
        'stroke-linecap': 'round', 'stroke-linejoin': 'round'}];
    for (const part of parts) {
        const path = document.createElementNS(ns, 'path');
        path.setAttribute('fill', 'var(--k-ink, currentColor)');
        for (const [key, value] of Object.entries(part))
            path.setAttribute(key, value);
        glyph.appendChild(path);
    }
    return glyph;
}

function defaultRule(item) {
    const brand = service(item);
    if (brand) {
        const {webp} = services.logos[brand];
        return webp ? E('img', {class: 'kedrtm-item-icon', alt: '', width: '20', height: '20',
            'aria-hidden': 'true', 'data-service-logo': brand, src: 'data:image/webp;base64,' + webp}) :
            svg(shapes.rule, brand);
    }
    if (item?.custom_rule || /^list_/.test(item?.id || '') || /^Custom\s*\//i.test(item?.label || ''))
        return svg(shapes.rule);
    const scope = item?.ownership_scope || item?.scope;
    return svg(['aggregate', 'category', 'ecosystem', 'provider'].includes(scope) ? shapes.category : shapes.rule);
}

function preview(data) {
    return E('img', {class: 'kedrtm-item-icon', alt: '', width: '20', height: '20',
        'aria-hidden': 'true', src: pngPrefix + data});
}

function rule(item) {
    const fallback = defaultRule(item);
    const hash = item?.icon_sha256;
    if (!hash) return fallback;
    const placeholder = E('span', {class: 'kedrtm-item-icon'}, [fallback]);
    if (!customIcons.has(hash)) {
        const pending = readIcon(item.id).then(result => {
            if (result?.sha256 === hash && typeof result.data === 'string') return result.data;
            throw new Error('Rule icon changed');
        }).catch(() => {
            customIcons.delete(hash);
            return null;
        });
        customIcons.set(hash, pending);
    }
    customIcons.get(hash).then(data => {
        if (!data) return;
        const image = preview(data);
        image.decode().then(() => placeholder.replaceChildren(image)).catch(() => {});
    });
    return placeholder;
}

async function readFile(file) {
    const types = {svg: 'image/svg+xml', webp: 'image/webp', png: 'image/png'};
    const extension = /\.(svg|webp|png)$/i.exec(file.name)?.[1].toLowerCase();
    if (!extension) throw new Error(_('Выберите файл SVG, WebP или PNG.'));
    if (file.size > 2 * 1024 * 1024) throw new Error(_('Размер иконки не должен превышать 2 МБ.'));

    const url = URL.createObjectURL(file.slice(0, file.size, types[extension]));
    try {
        const image = new Image();
        image.src = url;
        await image.decode();
        const width = image.naturalWidth;
        const height = image.naturalHeight;
        if (!width || !height) throw new Error();
        const canvas = document.createElement('canvas');
        const size = 48;
        canvas.width = canvas.height = size;
        const scale = size / Math.max(width, height);
        const w = width * scale;
        const h = height * scale;
        canvas.getContext('2d').drawImage(image, (size - w) / 2, (size - h) / 2, w, h);
        return canvas.toDataURL('image/png').slice(pngPrefix.length);
    } catch (_) {
        throw new Error(_('Не удалось прочитать изображение.'));
    } finally {
        URL.revokeObjectURL(url);
    }
}

return baseclass.extend({
    proxy: kind => svg(shapes.proxy, Object.hasOwn(proxyLogos, kind) ? proxyLogos[kind] : null),
    rule,
    preview,
    readFile
});
