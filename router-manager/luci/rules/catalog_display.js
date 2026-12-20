'use strict';
'require baseclass';

const families = {
    youtube: ['youtube', 'youtube_zapret_local_domains_ruleset', 'youtube_zapret_user_domains_ruleset'],
    discord: ['discord', 'discord_zapret_local_domains_ruleset', 'discord_zapret_user_domains_ruleset'],
    telegram: ['telegram', 'catalog_telegram', 'telegram_capture_extra'],
    ...Object.fromEntries(['twitter', 'tiktok', 'roblox', 'cloudflare', 'digitalocean', 'hetzner', 'meta']
        .map(id => [id, [id, 'catalog_' + id]]))
};
const canonical = new Map(Object.entries(families).flatMap(([id, members]) => members.map(member => [member, id])));
const names = {
    youtube: 'Streaming / YouTube', hdrezka: 'Streaming / HDrezka', anime: 'Streaming / Anime',
    porn: 'Categories / Porn', news: 'Categories / News', block: 'Categories / Blocked sites',
    geoblock: 'Categories / Geoblocked sites', russia_inside: 'Regions / Russia (inside)',
    russia_outside: 'Regions / Russia (outside)', ukraine_inside: 'Regions / Ukraine (inside)',
    telegram: 'Messaging / Telegram', discord: 'Messaging / Discord',
    tiktok: 'Social / TikTok', twitter: 'Social / X (Twitter)', meta: 'Ecosystems / Meta', roblox: 'Gaming / Roblox',
    google_play: 'Ecosystems / Google Play', hodca: 'Categories / Hodca',
    cloudflare: 'Cloud / Cloudflare', cloudfront: 'Cloud / CloudFront', digitalocean: 'Cloud / DigitalOcean',
    hetzner: 'Cloud / Hetzner', ovh: 'Cloud / OVH'
};
const sourceNames = {
    youtube: _('Внешний список'),
    youtube_zapret_local_domains_ruleset: _('Локальный список Zapret'),
    youtube_zapret_user_domains_ruleset: _('Пользовательский список Zapret'),
    discord: _('Основной список Discord'),
    discord_zapret_local_domains_ruleset: _('Локальный список Zapret'),
    discord_zapret_user_domains_ruleset: _('Пользовательский список Zapret'),
    telegram: _('Основной список Telegram'),
    telegram_capture_extra: _('Импорт правил перехвата Telegram')
};
const byName = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
const collectionLabels = {Custom: _('Пользовательские'), Categories: _('Общие'), Streaming: _('Видео'),
    Messaging: _('Мессенджеры'), Games: _('Игры'), Social: _('Соцсети'), Ecosystems: _('Экосистемы'),
    Cloud: _('Облако'), Regions: _('Регионы'), AI: _('ИИ'), Development: _('Разработка')};

// A host route has the same spelling as a single address in the editor.
function ipText(value) {
    if (value.endsWith('/32') && /^(?:\d{1,3}\.){3}\d{1,3}\/32$/.test(value)) return value.slice(0, -3);
    if (value.endsWith('/128') && /^[a-f0-9]*:[a-f0-9:.]+\/128$/i.test(value)) return value.slice(0, -4);
    return value;
}

function label(item) {
    const id = canonical.get(item.id) || item.id;
    if (Object.hasOwn(names, id)) return names[id];
    const raw = (item.label || item.id).trim();
    if (item.collection) return raw;
    if (raw.includes(' / ')) return raw;
    return 'Custom / ' + raw.replace(/_/g, ' ');
}

function group(items) {
    const rows = new Map();
    const labels = new Map();
    for (const item of items || []) {
        const id = canonical.get(item.id) || item.id;
        const caption = label(item), key = normalizedName(caption);
        const separator = caption.indexOf(' / ');
        const customCollection = id !== 'youtube' && id !== 'discord' && item.collection;
        const collection = customCollection || (separator < 0 ? 'Custom' : caption.slice(0, separator));
        const raw = customCollection ? (item.label || item.id).trim() : separator < 0 ? caption : caption.slice(separator + 3);
        const name = ipText(raw);
        const title = name !== raw && caption.endsWith(raw) ? caption.slice(0, -raw.length) + name : caption;
        const group = rows.get(id) || labels.get(key) || {id, label: title, name,
            collection: collection === 'Gaming' ? 'Games' : collection, sources: []};
        rows.set(id, group);
        labels.set(key, group);
        group.sources.push(item);
    }
    return [...new Set(rows.values())].sort((a, b) => byName.compare(a.label, b.label) || a.id.localeCompare(b.id));
}

function collections(groups, key = group => group.collection) {
    const categories = new Map();
    for (const group of groups) {
        const name = key(group);
        if (!categories.has(name)) categories.set(name, []);
        categories.get(name).push(group);
    }
    for (const rows of categories.values()) rows.sort((a, b) => byName.compare(a.name, b.name));
    return [...categories].sort(([a], [b]) => byName.compare(a, b));
}

function collectionLabel(name) {
    return Object.hasOwn(collectionLabels, name) ? collectionLabels[name] : name;
}

function normalizedName(value) {
    return value.normalize('NFKC').toLowerCase().trim().replace(/\s*\/\s*/g, '/').replace(/[\s_]+/g, ' ');
}

function matchingName(groups, name) {
    const key = normalizedName(name).split('/').at(-1).trim();
    return groups.some(group => [group.label, ...group.sources.map(item => item.label || item.id)]
        .some(label => normalizedName(label).split('/').at(-1) === key));
}

function primary(group) {
    return group.sources.find(item => item.id === group.id) || group.sources[0];
}

function source(item) {
    return Object.hasOwn(sourceNames, item.id) ? sourceNames[item.id] : ipText(item.label || item.id);
}

return baseclass.extend({label, group, collections, collectionLabel, source, primary, matchingName, ipText});
