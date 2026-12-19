'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.service_logos_v4 as services';

const readIcon = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'rule_icon', params: ['id']});
const readProxyIcon = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'proxy_icon', params: ['id']});
const favicon = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'icon_favicon', params: ['url']});
const saveIcon = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'icon_save',
    params: ['target', 'id', 'sha256', 'data']});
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
    duckai: 'duckduckgo', cloudflaregateway: 'cloudflare', porn: 'adult', block: 'shield',
    geoblock: 'globe', russiainside: 'russia', russiaoutside: 'russia', ukraineinside: 'ukraine'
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

function defaultProxy(item) {
    const kind = item?.kind;
    if (kind === 'vless' || kind === 'vless_subscription') {
        return E('img', {class: 'kedrtm-item-icon kedrtm-vless-logo', src: L.resource('routermanager/assets/vless_v2.svg'),
            alt: '', width: '20', height: '19'});
    }
    return svg(shapes.proxy, Object.hasOwn(proxyLogos, kind) ? proxyLogos[kind] : null);
}

function custom(item, fallback, load) {
    const hash = item?.icon_sha256;
    if (!hash) return fallback;
    const placeholder = E('span', {class: 'kedrtm-item-icon'}, [fallback]);
    if (!customIcons.has(hash)) {
        const pending = load(item.id).then(result => {
            if (result?.sha256 === hash && typeof result.data === 'string') return result.data;
            throw new Error('Icon changed');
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

const rule = item => custom(item, defaultRule(item), readIcon);
const proxy = item => custom(item, defaultProxy(item), readProxyIcon);

async function readFile(file) {
    const types = {svg: 'image/svg+xml', webp: 'image/webp', png: 'image/png'};
    const extension = /\.(svg|webp|png)$/i.exec(file.name)?.[1].toLowerCase();
    if (!extension) throw new Error(_('Выберите файл SVG, WebP или PNG.'));
    if (file.size > 2 * 1024 * 1024) throw new Error(_('Размер иконки не должен превышать 2 МБ.'));

    return normalize(file.slice(0, file.size, types[extension]));
}

async function readSite(site) {
    const result = await favicon(site);
    if (!result?.data) throw new Error(result?.error || _('Не удалось загрузить иконку сайта.'));
    const bytes = Uint8Array.from(atob(result.data), c => c.charCodeAt(0));
    return normalize(new Blob([bytes], {type: result.mime}));
}

async function normalize(blob) {
    const url = URL.createObjectURL(blob);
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
    } catch {
        throw new Error(_('Не удалось прочитать изображение.'));
    } finally {
        URL.revokeObjectURL(url);
    }
}

function picker({initial, fallback, canReset = false, onChange} = {}) {
    const file = E('input', {type: 'file', accept: '.svg,.webp,.png,image/svg+xml,image/webp,image/png',
        'data-icon-file': 'true'});
    const current = E('span', {class: 'kedrtm-rule-title'}, initial?.());
    const loading = E('progress', {'aria-label': _('Загрузка иконки'), hidden: true});
    const feedback = E('p', {class: 'alert-message warning', role: 'status', hidden: true});
    const site = E('input', {type: 'text', inputmode: 'url', maxlength: 2048, autocomplete: 'off',
        placeholder: 'https://example.com', 'data-icon-site': 'true'});
    const download = E('button', {class: 'btn', type: 'button', 'data-icon-fetch': 'true', disabled: true,
        click: () => load(() => readSite(site.value.trim()))}, _('Загрузить'));
    let data, ready = true, generation = 0;
    const reset = E('button', {type: 'button', class: 'btn', 'data-icon-reset': 'true',
        click: () => {
            generation++;
            file.value = site.value = '';
            download.disabled = true;
            data = '';
            ready = true;
            reset.hidden = feedback.hidden = loading.hidden = true;
            current.replaceChildren(...(fallback ? [fallback()] : []));
            onChange?.();
        }}, _('Убрать иконку'));
    reset.hidden = !canReset;
    async function load(read) {
        const request = ++generation;
        ready = false;
        download.disabled = true;
        reset.hidden = false;
        feedback.hidden = true;
        loading.hidden = false;
        onChange?.();
        try {
            const next = await read();
            if (request !== generation) return;
            data = next;
            ready = true;
            current.replaceChildren(preview(data));
        } catch (error) {
            if (request !== generation) return;
            feedback.textContent = error.message;
            feedback.hidden = false;
        } finally {
            if (request === generation) {
                download.disabled = !site.value.trim();
                loading.hidden = true;
                onChange?.();
            }
        }
    }
    file.addEventListener('change', () => {
        const chosen = file.files[0];
        if (!chosen) return;
        site.value = '';
        load(() => readFile(chosen));
    });
    site.addEventListener('input', () => {
        generation++;
        file.value = '';
        feedback.hidden = loading.hidden = true;
        download.disabled = ready = !site.value.trim();
        reset.hidden = !canReset && !data && ready;
        onChange?.();
    });
    site.addEventListener('keydown', event => {
        if (event.key === 'Enter' && !event.isComposing) {
            event.preventDefault();
            download.click();
        }
    });
    const node = E('div', {}, [
        E('label', {class: 'kedrtm-field'}, [E('span', {class: 'kedrtm-rule-title'},
            [current, _('Иконка (SVG, WebP или PNG)')]), file]),
        E('div', {class: 'kedrtm-favicon'}, [
            E('label', {class: 'kedrtm-field'}, [_('Ссылка на картинку или сайт (favicon)'), site]), download
        ]), reset, loading, feedback
    ]);
    return {node, get ready() { return ready; }, get data() { return data; }};
}

function iconEditor(target, item, {cancel, onSaved, onBusy}) {
    let sha256 = item.icon_sha256;
    const makePicker = () => picker({
        initial: () => (target === 'rule' ? rule : proxy)({...item, icon_sha256: sha256}),
        fallback: () => target === 'rule' ? defaultRule(item) : defaultProxy(item),
        canReset: !!sha256,
        onChange() {
            save.disabled = !input.ready || input.data === undefined;
            feedback.textContent = '';
        }
    });
    let input = makePicker();
    const field = E('div', {}, input.node);
    const feedback = E('p', {class: 'kedrtm-form-status', role: 'status'});
    const saving = E('progress', {'aria-label': _('Сохранение иконки'), hidden: true});
    const save = E('button', {type: 'button', class: cancel ? 'btn cbi-button-action' : 'btn', disabled: true,
        'data-icon-save': 'true', click: async () => {
            if (save.disabled || !form.isConnected) return;
            save.disabled = field.inert = true;
            if (cancel) cancel.disabled = true;
            saving.hidden = false;
            feedback.textContent = _('Сохранение…');
            try {
                onBusy?.(true);
                const result = await saveIcon(target, item.id, sha256 || '', input.data);
                if (!result?.saved) throw new Error(result?.error || _('Не удалось сохранить иконку.'));
                sha256 = result.sha256;
                if (cancel && form.isConnected) ui.hideModal();
                else {
                    input = makePicker();
                    field.replaceChildren(input.node);
                    feedback.textContent = _('Иконка сохранена.');
                }
                onSaved?.(sha256);
            } catch (error) {
                feedback.textContent = error.message || String(error);
                save.disabled = false;
            } finally {
                field.inert = false;
                saving.hidden = true;
                if (cancel) cancel.disabled = false;
                onBusy?.(false);
            }
        }}, cancel ? _('Сохранить') : _('Сохранить иконку'));
    const form = E('div', {'data-icon-editor': target}, [field, saving, feedback,
        cancel ? E('div', {class: 'kedrtm-form-actions'}, [cancel, save]) : save]);
    return form;
}

function edit(target, item, onSaved) {
    const title = target === 'rule' ? _('Иконка правила') : _('Иконка прокси');
    const cancel = E('button', {type: 'button', class: 'btn', click: ui.hideModal}, _('Отмена'));
    ui.showModal(title, [E('p', {}, item.label || item.id), iconEditor(target, item, {cancel, onSaved})]);
}

return baseclass.extend({
    proxy,
    rule,
    picker,
    edit,
    iconEditor
});
