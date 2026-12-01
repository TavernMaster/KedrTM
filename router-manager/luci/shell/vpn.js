'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.operation_v2 as operation';

const read = rpc.declare({object: 'luci.kedrtm', method: 'vpn_read'});
const action = rpc.declare({object: 'luci.kedrtm', method: 'vpn_action', params: ['action', 'value']});
const share = rpc.declare({object: 'luci.kedrtm', method: 'vpn_share', params: ['id']});
const maxPemSize = 32 * 1024;
const certificateExtensions = '.pem,.crt,.cer,.der,.ca,.ca-bundle,.p7b,.p7c';

function checked(response) {
    if (!response || response.error) throw new Error(response?.error || _('VPN-сервер недоступен'));
    return response;
}

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

async function analyzeSni(value, progress) {
    const phases = {
        downloading: [_('Скачивание сканера…'), 0],
        analyzing: [_('Проверка сайтов…'), 1],
        cleaning: [_('Удаление сканера…'), 2],
        done: [_('Сканер удалён.'), 3]
    };
    progress.update(...phases.downloading, 3);
    let result = checked(await action('sni_start', value));
    const id = result.id;
    const deadline = Date.now() + 55000;
    while (result.id === id && phases[result.phase]) {
        progress.update(...phases[result.phase], 3);
        if (result.phase === 'done') {
            await delay(300);
            return result.results;
        }
        if (Date.now() >= deadline) throw new Error(_('Время ожидания анализа SNI истекло.'));
        await delay(350);
        result = checked(await action('sni_status', id));
    }
    throw new Error(result.message || _('Анализ SNI завершился ошибкой.'));
}

function button(label, handler, style) {
    return E('button', {type: 'button', class: 'btn' + (style ? ' ' + style : ''), click: handler}, label);
}

function input(label, name, value, hint, placeholder, type = 'text') {
    const id = 'kedrtm-vpn-' + name;
    const field = E('input', {class: 'cbi-input-text', id, type, name, value, placeholder,
        'aria-describedby': id + '-hint', autocomplete: 'off', spellcheck: 'false'});
    if (type === 'number') { field.min = name === 'port' ? 1 : 1024; field.max = 65535; field.required = true; }
    return {field, element: E('div', {class: 'kedrtm-vpn-field'}, [
        E('label', {for: id}, label), field,
        E('small', {class: 'kedrtm-vpn-hint', id: id + '-hint'}, hint)
    ])};
}

function shareField(name, label, value) {
    if (!value) return null;
    const id = 'kedrtm-vpn-share-' + name;
    const field = E('input', {class: 'cbi-input-text', id, type: 'text', readonly: '', value,
        spellcheck: 'false', dir: 'ltr'});
    const feedback = E('small', {class: 'kedrtm-vpn-share-feedback', role: 'status'});
    const copy = button(_('Копировать'), async () => {
        feedback.textContent = '';
        let copied = false;
        try {
            await navigator.clipboard.writeText(value);
            copied = true;
        } catch {
            field.select();
            try { copied = document.execCommand('copy'); }
            catch { copied = false; }
        }
        if (copied) copy.textContent = _('Скопировано');
        else feedback.textContent = _('Не удалось скопировать ссылку.');
    }, 'kedrtm-vpn-share-copy');
    copy.setAttribute('aria-label', _('%s · копировать').format(label));
    return E('div', {class: 'kedrtm-vpn-share-row'}, [E('label', {for: id}, label), field, copy, feedback]);
}

function certificateField(id, label, hint, extensions, reportError) {
    const field = E('textarea', {
        class: 'cbi-input-textarea', rows: 3, maxlength: maxPemSize,
        spellcheck: 'false', autocomplete: 'off', 'aria-label': label,
        placeholder: _('Вставьте PEM-текст')
    });
    const picker = E('input', {id, type: 'file', accept: extensions, 'aria-describedby': id + '-hint'});
    const paste = E('details', {class: 'kedrtm-vpn-paste'}, [E('summary', {}, _('Вставить PEM-текст')), field]);
    let selected;
    picker.addEventListener('change', async () => {
        selected = null;
        field.value = '';
        const file = picker.files[0];
        if (!file) return;
        try {
            if (file.size > maxPemSize) throw new Error(_('Файл больше 32 КиБ.'));
            const bytes = new Uint8Array(await file.arrayBuffer());
            if (picker.files[0] !== file) return;
            selected = bytes[0] === 0x30
                ? {der: btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(''))}
                : new TextDecoder().decode(bytes);
            paste.open = false;
        } catch (error) {
            reportError(error);
        }
    });
    const element = E('div', {class: 'kedrtm-vpn-field'}, [
        E('label', {for: id}, label),
        E('small', {class: 'kedrtm-vpn-hint', id: id + '-hint'}, hint),
        picker, paste
    ]);
    return {
        element,
        value: () => field.value.trim() || selected,
        clear: () => { picker.value = ''; field.value = ''; selected = null; paste.open = false; }
    };
}

return baseclass.extend({
    load: function() { return read().then(checked); },
    render: function(initial) {
        const pane = E('section', {class: 'kedrtm-vpn'});
        const content = E('div');
        const moduleStatus = E('p', {hidden: true, role: 'status'}, _('VPN-сервер выключен во вкладке «Модули».'));
        const status = E('p', {class: 'kedrtm-vpn-feedback', role: 'status'});
        const settingsId = 'kedrtm-vpn-settings';
        const applyButton = E('button', {type: 'submit', form: settingsId, class: 'btn cbi-button-action'}, _('Применить'));
        const resetButton = button(_('Сбросить'), resetSettings);
        const controls = E('div', {class: 'kedrtm-routing-controls', role: 'group', 'aria-label': _('Настройки VPN')},
            [applyButton, resetButton]);
        pane.tabActions = E('div', {class: 'kedrtm-routing-actions'}, controls);
        const runningLabel = E('span', {class: 'kedrtm-vpn-power-status', role: 'status'});
        const toggle = E('button', {type: 'button', class: 'kedrtm-power-switch', role: 'switch',
            'aria-label': _('VPN-сервер'), click: () => apply(data.running ? 'stop' : 'start', '')},
            E('span', {class: 'kedrtm-power-track', 'aria-hidden': 'true'}));
        const power = E('div', {class: 'cbi-section kedrtm-vpn-power'}, [runningLabel, toggle]);
        pane.append(moduleStatus, content);
        let data = null, settings = null, busy = false, revision = 0;

        function settingFields() {
            return Array.from(settings?.querySelectorAll('input[name]') || []);
        }

        function draftFields() {
            return settingFields().filter(field => field.value.trim() !== String(data.network[field.name] ?? ''));
        }

        function updateControls() {
            const dirty = draftFields().length > 0;
            controls.hidden = !dirty || busy || !!data?.module_disabled;
            applyButton.disabled = resetButton.disabled = controls.hidden;
            const running = Boolean(data?.running);
            toggle.disabled = busy || !!data?.module_disabled || !(data?.configured || running);
            toggle.setAttribute('aria-checked', String(running));
            runningLabel.dataset.running = String(running);
            runningLabel.textContent = running ? _('Работает') : _('Остановлен');
        }

        function resetSettings() {
            if (busy) return;
            for (const field of settingFields()) field.value = data.network[field.name] ?? '';
            status.textContent = '';
            updateControls();
        }

        function saveSettings() {
            if (busy || !draftFields().length || !settings.reportValidity()) return;
            const fields = Object.fromEntries(settingFields().map(field =>
                [field.name, field.type === 'number' ? field.valueAsNumber : field.value.trim()]));
            return apply('settings', JSON.stringify(fields), {complete: next => draw(next, false)});
        }
        async function showLinks(user, subscriptionsEnabled) {
            try {
                const result = checked(await share(user.id));
                const fields = [shareField('vless', _('VLESS-ссылка'), result.link),
                    shareField('subscription', _('Подписка'), result.subscription)].filter(Boolean);
                const actions = E('div', {class: 'kedrtm-vpn-share-actions'}, [
                    subscriptionsEnabled ? button(result.subscription ? _('Обновить ссылку подписки') : _('Выдать подписку'), async () => {
                        if (await apply('subscription_new', user.id)) await showLinks(user, subscriptionsEnabled);
                    }) : '',
                    result.subscription ? button(_('Отозвать подписку'), async () => {
                        if (await apply('subscription_revoke', user.id)) await showLinks(user, subscriptionsEnabled);
                    }) : '',
                    button(_('Закрыть'), () => ui.hideModal())
                ]);
                ui.showModal(user.name, [E('div', {class: 'kedrtm-vpn-share'}, [...fields, actions])]);
            } catch (error) {
                showError(error);
            }
        }
        function draw(next, keepDraft = true) {
            const draft = keepDraft ? new Map(draftFields().map(field => [field.name, field.value])) : new Map();
            data = next;
            settings = null;
            moduleStatus.hidden = !data.module_disabled;
            content.dataset.moduleInactive = String(!!data.module_disabled);
            content.inert = !!data.module_disabled;
            if (!data.installed) {
                content.replaceChildren(E('p', {}, _('Установите «VPN-сервер» во вкладке «Модули».')));
                updateControls();
                return;
            }
            const vpnHost = input(_('Публичный адрес VPN'), 'host', data.network.host,
                _('Публичный IP роутера или DNS-имя, по которому подключается VPN-клиент.'), 'vpn.example.net');
            const vpnPort = input(_('TCP-порт VPN'), 'port', data.network.port,
                _('Если порт уже проброшен с WAN, VPN разделит его с действующим сервисом.'), '8443', 'number');
            const cover = input(_('SNI REALITY'), 'cover', data.network.cover,
                _('Имя сайта прикрытия для REALITY, например www.cloudflare.com.'), 'www.cloudflare.com');
            const scanner = E('div', {class: 'kedrtm-vpn-field'});
            if (data.scanner?.supported) {
                const candidates = E('textarea', {class: 'cbi-input-textarea', rows: 2, maxlength: 2040,
                    'aria-label': _('Имена сайтов для проверки'), placeholder: _('До восьми доменов через пробел. Пусто — список по умолчанию.')});
                const answers = E('div', {class: 'kedrtm-vpn-users'});
                const feedback = E('p', {class: 'kedrtm-vpn-feedback', role: 'status'});
                const scan = button(_('Анализировать SNI'), async () => {
                    if (busy) return;
                    busy = scan.disabled = true;
                    updateControls();
                    feedback.textContent = '';
                    feedback.classList.remove('error');
                    answers.replaceChildren();
                    try {
                        const results = await operation.run(_('Анализ SNI'),
                            progress => analyzeSni(candidates.value.trim(), progress));
                        for (const item of results) {
                            answers.append(E('div', {class: 'kedrtm-vpn-user'}, [
                                E('span', {}, `${item.domain} · ${item.milliseconds} ${_('мс')}`),
                                button(_('Выбрать SNI'), () => {
                                    cover.field.value = item.domain;
                                    updateControls();
                                })
                            ]));
                        }
                        if (!results.length) feedback.textContent = _('Подходящие сайты не найдены.');
                    } catch (error) {
                        showError(error, feedback);
                    } finally {
                        busy = scan.disabled = false;
                        updateControls();
                    }
                });
                scanner.append(candidates, E('div', {class: 'kedrtm-vpn-user-actions'}, scan), feedback, answers);
            }
            const subscriptionHost = input(_('Домен подписки'), 'subscription_host', data.network.subscription_host,
                _('Имя из сертификата. Можно использовать тот же домен, что и для VPN.'), 'vpn.example.net');
            const subscriptionPort = input(_('TCP-порт HTTPS'), 'subscription_port', data.network.subscription_port,
                _('Порт скачивания профилей. Должен отличаться от порта VPN.'), '8444', 'number');

            const tlsStatus = E('span', {class: 'kedrtm-vpn-flag', 'data-ready': data.certificate_installed ? 'true' : 'false'},
                data.certificate_installed ? _('Сохранён') : _('Не загружен'));
            const certificateFeedback = E('p', {class: 'kedrtm-vpn-feedback', role: 'status'});
            const reportCertificateError = error => showError(error, certificateFeedback);
            const certificate = certificateField('kedrtm-vpn-cert', _('Сертификат сайта'),
                _('«Сертификат» из REG.RU или fullchain.pem из Certbot.'), certificateExtensions, reportCertificateError);
            const chain = certificateField('kedrtm-vpn-chain', _('Цепочка сертификатов'),
                _('«Корневой сертификат» из REG.RU. При загрузке fullchain оставь это поле пустым.'),
                certificateExtensions, reportCertificateError);
            const key = certificateField('kedrtm-vpn-key', _('Приватный ключ'),
                _('Private Key из REG.RU или privkey.pem из Certbot.'), '.pem,.key,.der', reportCertificateError);
            const importTitle = E('summary', {}, data.certificate_installed ? _('Заменить сертификат') : _('Загрузить сертификат'));
            const upload = button(_('Сохранить сертификат и адрес подписки'), () => {
                const domain = subscriptionHost.field.value.trim();
                const port = subscriptionPort.field.valueAsNumber;
                const payload = {domain, port, certificate: certificate.value(), chain: chain.value(), key: key.value()};
                if (!payload.domain || !payload.certificate || !payload.key) {
                    reportCertificateError(new Error(_('Укажи домен подписки и добавь сертификат и приватный ключ.')));
                    return;
                }
                if (!subscriptionPort.field.reportValidity()) return;
                return apply('certificate_save', JSON.stringify(payload), {
                    feedback: certificateFeedback,
                    message: _('Сертификат, домен и порт подписки сохранены.'),
                    complete: next => {
                        data = next;
                        tlsStatus.textContent = _('Сохранён');
                        tlsStatus.dataset.ready = 'true';
                        importTitle.textContent = _('Заменить сертификат');
                        importForm.open = false;
                        subscriptionHost.field.value = next.network.subscription_host;
                        subscriptionPort.field.value = next.network.subscription_port;
                        for (const field of [certificate, chain, key]) field.clear();
                    }
                });
            }, 'cbi-button-action');
            const https = new URL(window.location.href);
            https.protocol = 'https:';
            https.port = '';
            const importForm = E('details', {class: 'kedrtm-vpn-import'}, [
                importTitle,
                E('div', {class: 'kedrtm-vpn-import-fields'}, [certificate.element, chain.element, key.element, upload])
            ]);
            settings = E('form', {id: settingsId, class: 'kedrtm-vpn-settings', input: updateControls, submit: event => {
                event.preventDefault();
                return saveSettings();
            }}, [
                E('div', {class: 'kedrtm-vpn-columns'}, [
                    E('section', {class: 'cbi-section kedrtm-vpn-card'}, [
                        E('div', {class: 'kedrtm-vpn-card-header'}, E('h3', {}, _('Подключение к VPN'))),
                        E('div', {class: 'kedrtm-vpn-fields'}, [vpnHost.element, vpnPort.element]),
                        cover.element, scanner
                    ]),
                    E('div', {class: 'kedrtm-vpn-column'}, [
                        power,
                        E('section', {class: 'cbi-section kedrtm-vpn-card'}, [
                            E('div', {class: 'kedrtm-vpn-card-header'}, E('h3', {}, _('HTTPS-подписки'))),
                            E('div', {class: 'kedrtm-vpn-fields'}, [subscriptionHost.element, subscriptionPort.element]),
                            E('p', {class: 'kedrtm-vpn-intro'}, _('Оставь домен пустым, если раздаёшь обычные VLESS-ссылки.')),
                            E('div', {class: 'kedrtm-vpn-tls'}, [
                                E('div', {class: 'kedrtm-vpn-card-header'}, [E('h4', {}, _('Сертификат подписок')), tlsStatus]),
                                window.isSecureContext ? importForm : E('a', {href: https.href},
                                    _('Открой LuCI по HTTPS для загрузки сертификата и ключа.')),
                                certificateFeedback
                            ])
                        ])
                    ])
                ]),
                data.configured ? '' : E('small', {class: 'kedrtm-vpn-hint'}, _('Для запуска укажи и сохрани публичный адрес VPN.')),
                status
            ]);
            for (const field of settingFields()) {
                if (draft.has(field.name)) field.value = draft.get(field.name);
            }
            const name = E('input', {class: 'cbi-input-text', type: 'text', placeholder: _('Имя пользователя'),
                autocomplete: 'off', maxlength: 64, 'aria-label': _('Имя пользователя')});
            const form = E('form', {class: 'kedrtm-vpn-user-add', submit: event => {
                event.preventDefault();
                return apply('add', name.value);
            }}, [name, E('button', {type: 'submit', class: 'btn cbi-button-action'}, _('Добавить'))]);
            const list = E('div', {class: 'kedrtm-vpn-users'});
            for (const user of data.users) {
                const useRules = E('input', {type: 'checkbox'});
                useRules.checked = user.use_kedrtm === true;
                useRules.addEventListener('change', async () => {
                    useRules.disabled = true;
                    const saved = await apply('user_egress', JSON.stringify({id: user.id, use_kedrtm: useRules.checked}));
                    if (!saved) useRules.checked = user.use_kedrtm === true;
                    useRules.disabled = false;
                });
                list.append(E('div', {class: 'kedrtm-vpn-user'}, [
                    E('div', {class: 'kedrtm-vpn-user-info'}, [E('strong', {}, user.name),
                        E('label', {class: 'kedrtm-vpn-user-routing', title: _('Применяет правила маршрутизации к новым соединениям пользователя. Требует включённого ядра KedrTM.')},
                            [useRules, ' ', _('По правилам KedrTM')])]), E('div', {class: 'kedrtm-vpn-user-actions'}, [
                    button(_('Ссылки'), () => showLinks(user, Boolean(data.network.subscription_host))),
                    button(_('Удалить'), () => ui.showModal(_('Удаление пользователя'), [
                        E('p', {}, _('Его подключения и подписка перестанут работать.')),
                        E('div', {class: 'right'}, [
                            button(_('Отмена'), () => ui.hideModal()),
                            button(_('Удалить'), async () => {
                                if (await apply('remove', user.id)) ui.hideModal();
                            }, 'cbi-button-negative')
                        ])
                    ]), 'cbi-button-remove')])
                ]));
            }
            content.replaceChildren(settings, ...(data.configured ? [E('section', {class: 'cbi-section kedrtm-vpn-card'}, [
                E('div', {class: 'kedrtm-vpn-card-header'}, E('h3', {}, _('Пользователи'))), form, list
            ])] : []));
            updateControls();
        }
        function showError(error, feedback = status) {
            feedback.textContent = String(error.message || error);
            feedback.classList.add('error');
        }
        async function apply(method, value, {complete = draw, feedback = status, message = _('Сохранено')} = {}) {
            if (busy) return false;
            busy = true;
            revision++;
            updateControls();
            feedback.textContent = _('Применение…');
            feedback.classList.remove('error');
            try {
                const title = {start: _('Включение VPN-сервера'), stop: _('Выключение VPN-сервера'),
                    settings: _('Сохранение настроек VPN'), certificate_save: _('Сохранение сертификата')}[method];
                const execute = async () => checked(await action(method, value));
                complete(await (title ? operation.run(title, execute) : execute()));
                feedback.textContent = message;
                return true;
            } catch (error) {
                showError(error, feedback);
                return false;
            } finally {
                busy = false;
                updateControls();
            }
        }
        pane.refresh = async () => {
            if (busy) return;
            const refresh = ++revision;
            try {
                const next = checked(await read());
                if (refresh === revision && !busy) draw(next);
            } catch (error) {
                if (refresh === revision && !busy) showError(error);
            }
        };
        draw(checked(initial));
        return pane;
    }
});
