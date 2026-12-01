'use strict';
'require baseclass';

const labels = {
    vless: 'VLESS', vmess: 'VMess', shadowsocks: 'Shadowsocks', trojan: 'Trojan', anytls: 'AnyTLS',
    socks: 'SOCKS5', http: 'HTTP(S)', ssh: 'SSH', shadowtls: 'ShadowTLS + Shadowsocks'
};
const ports = { vless: 443, vmess: 443, shadowsocks: 8388, trojan: 443, anytls: 443, socks: 1080, http: 8080, ssh: 22, shadowtls: 443 };
const ciphers = ['aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305',
    '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305'];
const secrets = new Set(['uuid', 'password', 'private_key', 'private_key_passphrase', 'shadow_password', 'reality_public_key', 'reality_short_id']);

function make(kind, compat) {
    const controls = {};
    const fields = {};
    const clear = {};
    const saved = new Set();
    const node = E('div', {class: 'kedrtm-form-grid', 'data-core-proxy-fields': kind});

    function field(key, title, attrs, choices) {
        const attr = {'data-field': key, ...attrs};
        if (secrets.has(key)) {
            attr.autocomplete = 'new-password';
            attr.spellcheck = 'false';
        }
        const input = choices ? E('select', attr, choices.map(([value, text]) => E('option', {value}, text))) :
            key === 'private_key' ? E('textarea', {...attr, rows: 4, maxlength: '16384'}) : E('input', attr);
        controls[key] = input;
        const children = [E('span', {}, title), input];
        if (secrets.has(key) && !attrs.required) {
            const toggle = E('input', {type: 'checkbox', 'data-clear-secret': key});
            clear[key] = E('label', {style: 'display:none'}, [toggle, _('Удалить сохранённое значение')]);
            children.push(clear[key]);
        }
        fields[key] = E('div', {class: 'kedrtm-field'}, [
            E('label', {class: 'kedrtm-field'}, children.slice(0, 2)), ...children.slice(2)
        ]);
        node.appendChild(fields[key]);
        return input;
    }

    function text(key, title, required = false, placeholder = '') {
        return field(key, title, {type: secrets.has(key) ? 'password' : 'text', maxlength: '4096',
            autocomplete: secrets.has(key) ? 'new-password' : 'off', ...(required ? {required: true} : {}), placeholder});
    }

    function choice(key, title, values, initial = values[0]) {
        const input = field(key, title, {}, values.map(value => Array.isArray(value) ? value : [value, value]));
        input.value = Array.isArray(initial) ? initial[0] : initial;
        return input;
    }

    text('server', _('Сервер'), true, 'vpn.example.org');
    const port = field('server_port', _('Порт'), {type: 'number', min: '1', max: '65535', required: true});
    port.value = ports[kind];
    if (kind === 'vless' || kind === 'vmess') text('uuid', 'UUID', true);
    if (kind === 'vless') choice('flow', _('Поток VLESS'), [['', _('Стандартный')], 'xtls-rprx-vision']);
    if (kind === 'vmess') {
        choice('security', _('Шифрование VMess'), ['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero']);
        if (compat !== undefined) {
            const alterId = field('alter_id', 'Alter ID', {type: 'number', min: '0', max: '65535'});
            alterId.value = 0;
            alterId.disabled = !compat;
        }
    }
    if (kind === 'shadowsocks' || kind === 'shadowtls') choice('method', _('Шифр Shadowsocks'), ciphers);
    if (['http', 'socks', 'ssh'].includes(kind)) text('username', _('Имя пользователя'), kind === 'ssh');
    if (!['vless', 'vmess'].includes(kind)) text('password', kind === 'shadowtls' ? _('Пароль Shadowsocks') : _('Пароль'),
        ['shadowsocks', 'shadowtls', 'trojan', 'anytls'].includes(kind));
    if (kind === 'ssh') {
        text('host_key', _('Публичный ключ сервера SSH'), true, 'ssh-ed25519 …');
        text('private_key', _('Закрытый ключ SSH'));
        text('private_key_passphrase', _('Пароль ключа SSH'));
    }
    if (kind === 'shadowtls') {
        const version = choice('shadow_version', _('Версия ShadowTLS'),
            compat === undefined ? ['1', '2'] : ['1', '2', '3'], compat ? '3' : '2');
        if (compat === false) version.options[2].disabled = true;
        text('shadow_password', _('Пароль ShadowTLS'));
    }
    if (kind === 'vless') {
        choice('transport', _('Транспорт'), [['tcp', 'RAW (TCP)'], ['xhttp', 'XHTTP'], ['grpc', 'gRPC'], ['ws', 'WebSocket']]);
        choice('transport_security', _('Защита транспорта'), [['tls', 'TLS'], ['reality', 'REALITY']]);
        choice('xhttp_mode', _('Режим XHTTP'), ['auto', 'stream-one', 'stream-up', 'packet-up']);
        text('reality_public_key', _('Публичный ключ REALITY'), true);
        text('reality_short_id', 'Short ID');
        choice('fingerprint', _('Отпечаток TLS'), ['chrome', 'firefox', 'safari']);
    } else if (['vmess', 'trojan'].includes(kind)) {
        choice('transport', _('Транспорт'), [['tcp', 'TCP'], ['ws', 'WebSocket'], ['grpc', 'gRPC'], 'http', ['httpupgrade', 'HTTPUpgrade']]);
    }
    if (controls.transport) {
        text('path', _('Путь'), false, '/');
        text('host', 'Host');
        text('service_name', _('Имя сервиса gRPC'));
    }
    if (['vmess', 'trojan', 'http'].includes(kind)) {
        field('tls', kind === 'http' ? 'HTTPS' : 'TLS', {type: 'checkbox'}).checked = kind === 'trojan';
    }
    if (!['shadowsocks', 'ssh', 'socks'].includes(kind)) text('sni', 'TLS SNI');

    function visible(key, show) {
        if (fields[key]) fields[key].style.display = show ? '' : 'none';
    }

    function update() {
        const transport = controls.transport?.value;
        if (kind === 'vless') {
            const security = controls.transport_security;
            const allowReality = ['tcp', 'xhttp', 'grpc'].includes(transport);
            security.querySelector('option[value="reality"]').disabled = !allowReality;
            const plain = security.querySelector('option[value="none"]');
            if (plain) plain.disabled = transport === 'xhttp';
            if ((!allowReality && security.value === 'reality') || (transport === 'xhttp' && security.value === 'none')) security.value = 'tls';
            const reality = security.value === 'reality';
            visible('flow', transport === 'tcp' && security.value !== 'none');
            visible('xhttp_mode', transport === 'xhttp');
            for (const key of ['reality_public_key', 'reality_short_id', 'fingerprint']) visible(key, reality);
            visible('sni', security.value !== 'none');
            controls.sni.required = reality;
        } else {
            visible('sni', controls.tls?.checked || kind === 'anytls' || kind === 'shadowtls');
        }
        for (const key of ['path', 'host']) visible(key, ['ws', 'http', 'httpupgrade', 'xhttp'].includes(transport));
        visible('service_name', transport === 'grpc');
        visible('shadow_password', controls.shadow_version?.value !== '1');
        for (const [key, toggle] of Object.entries(clear)) toggle.style.display = saved.has(key) ? '' : 'none';
    }

    function fill(values, savedKeys) {
        if (kind === 'vless') {
            const transport = values.transport || 'tcp';
            if (['http', 'httpupgrade'].includes(transport)) {
                controls.transport.appendChild(E('option', {value: transport}, transport === 'http' ? 'HTTP' : 'HTTPUpgrade'));
            }
            const security = values.transport_security || (values.tls ? 'tls' : 'none');
            if (security === 'none') controls.transport_security.appendChild(E('option', {value: 'none'}, _('Без защиты')));
            values = {...values, transport, transport_security: security};
        }
        for (const key of savedKeys || []) saved.add(key);
        for (const [key, input] of Object.entries(controls)) {
            if (saved.has(key)) input.placeholder = _('Сохранено. Введите новое значение, чтобы заменить.');
            if (!Object.hasOwn(values, key)) continue;
            if (input.type === 'checkbox') input.checked = values[key];
            else input.value = values[key];
        }
        update();
    }

    function read() {
        const values = {};
        for (const [key, input] of Object.entries(controls)) {
            if (fields[key].style.display === 'none') continue;
            if (input.type === 'checkbox') {
                values[key] = input.checked;
                continue;
            }
            if (clear[key]?.firstElementChild.checked) {
                values[key] = '';
                continue;
            }
            const value = secrets.has(key) ? input.value : input.value.trim();
            if (!value && saved.has(key)) continue;
            if (!input.reportValidity()) throw new Error(_('Проверьте настройки прокси.'));
            if (key === 'transport_security' && value === 'none') values.tls = false;
            else if (value) values[key] = ['server_port', 'alter_id', 'shadow_version'].includes(key) ? Number(value) : value;
        }
        return values;
    }

    node.addEventListener('change', update);
    update();
    return {node, fill, read, usesXray: () => kind === 'vless' &&
        (controls.transport.value === 'xhttp' || controls.transport_security.value === 'reality')};
}

return baseclass.extend({labels, make, has: kind => Object.hasOwn(labels, kind),
    isInline: method => method.kind === 'vless_subscription' ||
        Object.hasOwn(labels, method.kind) && !(method.kind === 'vless' && method.socks_port),
    tcpOnly: kind => ['http', 'ssh', 'shadowtls'].includes(kind)});
