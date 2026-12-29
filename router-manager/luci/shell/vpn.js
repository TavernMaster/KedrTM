'use strict';
'require baseclass';
'require rpc';
'require routermanager.system_exceptions_v1 as systemExceptions';
'require ui';
'require routermanager.operation_v4 as operation';

const read = rpc.declare({object: 'luci.kedrtm', method: 'vpn_read'});
const action = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'vpn_action', params: ['action', 'value']});
const share = rpc.declare({object: 'luci.kedrtm', method: 'vpn_share', params: ['id']});
const maxPemSize = 32 * 1024;
const certificateExtensions = '.pem,.crt,.cer,.der,.ca,.ca-bundle,.p7b,.p7c';

function checked(response) {
    if (!response || response.error) throw new Error(response?.error || _('XRay-Server недоступен'));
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

function modalVisible(panel) {
    return panel.isConnected && document.body.classList.contains('modal-overlay-active');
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

const gigabyte = 1e9;

function limitSummary(limits) {
    const {expires_at, limit_bytes, used_bytes, expired, exhausted} = limits;
    const date = expires_at && new Date(expires_at * 1000).toLocaleString('ru-RU', {
        day:'2-digit', month:'2-digit', year:'numeric', hour:'2-digit', minute:'2-digit'
    });
    const amount = bytes => (bytes / gigabyte).toLocaleString('ru-RU', {maximumFractionDigits:3});
    const parts = [];
    if (date) parts.push((expired ? _('Срок истёк') : _('До')) + ' ' + date);
    if (exhausted) parts.push(_('Лимит исчерпан'));
    if (limit_bytes) parts.push(amount(used_bytes) + ' ' + _('из') + ' ' + amount(limit_bytes) + ' ' + _('ГБ'));
    return E('small', {class:'kedrtm-vpn-hint kedrtm-vpn-summary', 'data-blocked':String(!!(expired || exhausted))},
        parts.join(' · ') || _('Без ограничений'));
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
        const moduleStatus = E('p', {hidden: true, role: 'status'}, _('XRay-Server выключен во вкладке «Модули».'));
        const status = E('p', {class: 'kedrtm-vpn-feedback', role: 'status'});
        const addStatus = E('p', {class: 'kedrtm-vpn-feedback', role: 'status'});
        const settingsId = 'kedrtm-vpn-settings';
        const applyButton = E('button', {type: 'submit', form: settingsId, class: 'btn cbi-button-action'}, _('Применить'));
        const resetButton = button(_('Сбросить'), resetSettings);
        const controls = E('div', {class: 'kedrtm-routing-controls', role: 'group', 'aria-label': _('Настройки VPN')},
            [applyButton, resetButton]);
        pane.tabActions = E('div', {class: 'kedrtm-routing-actions'}, controls);
        const runningLabel = E('span', {class: 'kedrtm-vpn-power-status', role: 'status'});
        const toggle = E('button', {type: 'button', class: 'kedrtm-power-switch', role: 'switch',
            'aria-label': 'XRay-Server', click: () => apply(data.running ? 'stop' : 'start', '')},
            E('span', {class: 'kedrtm-power-track', 'aria-hidden': 'true'}));
        const power = E('div', {class: 'cbi-section kedrtm-vpn-power'}, [runningLabel, toggle]);
        pane.append(moduleStatus, content);
        let data = null, settings = null, busy = false, revision = 0;
        let userControls = [];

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
            for (const control of userControls) control.disabled = busy;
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
            const panel = E('div', {class: 'kedrtm-vpn-share'});
            const feedback = E('p', {role: 'status'});
            const close = button(_('Закрыть'), () => ui.hideModal());
            const actions = E('div', {class: 'kedrtm-vpn-share-actions'}, [close]);
            function loading(label) {
                feedback.textContent = label;
                feedback.classList.remove('error');
                actions.replaceChildren(close);
                panel.replaceChildren(feedback, E('progress', {'aria-label': label}), actions);
            }
            async function change(action) {
                if (busy) return;
                loading(_('Применение…'));
                const saved = await apply(action, user.id, {feedback});
                if (!modalVisible(panel)) return;
                if (saved) await load();
                else panel.replaceChildren(feedback, actions);
            }
            async function load() {
                loading(_('Загружаем ссылки…'));
                try {
                    const result = checked(await share(user.id));
                    if (!modalVisible(panel)) return;
                    const subscription = result.subscription;
                    const fields = [shareField('vless', _('VLESS-ссылка'), result.link),
                        shareField('subscription', _('Подписка'), subscription)].filter(Boolean);
                    if (subscriptionsEnabled) actions.insertBefore(button(subscription ? _('Обновить ссылку подписки') : _('Выдать подписку'),
                        () => change('subscription_new')), close);
                    if (subscription) actions.insertBefore(button(_('Отозвать подписку'),
                        () => change('subscription_revoke')), close);
                    panel.replaceChildren(...fields, actions);
                } catch (error) {
                    if (!modalVisible(panel)) return;
                    showError(error, feedback);
                    panel.replaceChildren(feedback, actions);
                }
            }
            ui.showModal(user.name, [panel]);
            await load();
        }
        async function showLimits(user) {
            const panel = E('form', {class:'kedrtm-vpn-limits'});
            const feedback = E('p', {class:'kedrtm-vpn-feedback', role:'status'}, _('Загружаем расход…'));
            const close = button(_('Отмена'), () => ui.hideModal());
            const actions = E('div', {class:'kedrtm-vpn-share-actions'}, [close]);
            panel.append(feedback, actions);
            ui.showModal(_('Лимиты VPN'), [panel]);
            let limits;
            try {
                limits = checked(await read()).users.find(row => row.id === user.id)?.limits;
                if (!limits) throw Error(_('Данные пользователя недоступны.'));
            } catch (error) {
                showError(error, feedback);
                return;
            }
            if (!modalVisible(panel)) return;
            const days = input(limits.expires_at && !limits.expired ? _('Продление в днях') : _('Срок в днях'),
                'extend_days', '', limits.expires_at && !limits.expired ?
                    _('Дни добавятся к текущему сроку. Пустое поле оставит срок без изменений.') :
                    _('Отсчёт начнётся после сохранения.'), limits.expires_at ? _('Не менять') : _('Без срока'), 'number');
            Object.assign(days.field, {min:1, max:3650, required:false});
            const clear = E('input', {type:'checkbox', name:'clear_expiry'});
            clear.addEventListener('change', () => { days.field.disabled = clear.checked; });
            const traffic = input(_('Лимит трафика в месяц, ГБ'), 'limit_gb',
                limits.limit_bytes ? limits.limit_bytes / gigabyte : '',
                _('Сумма приёма и передачи. Счётчик обнуляется 1-го числа в 00:00 UTC. Пустое поле снимает лимит.'),
                _('Без лимита'), 'number');
            Object.assign(traffic.field, {min:0.001, max:1000000, step:0.001, required:false});
            const reset = E('input', {type:'checkbox', name:'reset_usage'});
            const submit = E('button', {type:'submit', class:'btn cbi-button-action'}, _('Сохранить'));
            actions.append(submit);
            feedback.textContent = '';
            panel.replaceChildren(E('div', {class:'kedrtm-vpn-balance'}, [
                E('strong', {}, user.name), limitSummary(limits),
                limits.limit_bytes ? E('progress', {max:limits.limit_bytes, value:limits.used_bytes,
                    'aria-label':_('Использовано за месяц')}) : ''
            ]), days.element,
                limits.expires_at ? E('label', {}, [clear, _('Снять ограничение по сроку')]) : '',
                traffic.element, limits.limit_bytes ? E('label', {}, [reset, _('Сбросить расход за месяц')]) : '',
                feedback, actions);
            panel.addEventListener('submit', async event => {
                event.preventDefault();
                if (busy) return;
                const value = JSON.stringify({id:user.id, extend_days:clear.checked ? 0 : Number(days.field.value),
                    clear_expiry:clear.checked, limit_bytes:Math.round(Number(traffic.field.value) * gigabyte),
                    reset_usage:reset.checked});
                submit.disabled = true;
                const saved = await apply('user_limits', value, {feedback});
                submit.disabled = false;
                if (saved && modalVisible(panel)) ui.hideModal();
            });
        }
        function confirmRemoval(user) {
            const feedback = E('p', {role: 'status'});
            const close = button(_('Отмена'), () => ui.hideModal());
            const remove = button(_('Удалить'), async () => {
                if (busy) return;
                const progress = E('progress', {'aria-label': _('Удаление пользователя…')});
                close.textContent = _('Закрыть');
                actions.replaceChildren(close);
                feedback.before(progress);
                const saved = await apply('remove', user.id, {feedback});
                if (!modalVisible(panel)) return;
                if (saved) {
                    ui.hideModal();
                } else {
                    progress.remove();
                    close.textContent = _('Отмена');
                    actions.append(remove);
                }
            }, 'cbi-button-negative');
            const actions = E('div', {class: 'right'}, [close, remove]);
            const panel = E('div', {}, [E('p', {},
                _('Подключения пользователя «%s» завершатся, а подписка перестанет работать.').format(user.name)),
                feedback, actions]);
            ui.showModal(_('Удаление пользователя'), [panel]);
        }
        function draw(next, keepDraft = true) {
            const draft = keepDraft ? new Map(draftFields().map(field => [field.name, field.value])) : new Map();
            data = next;
            settings = null;
            userControls = [];
            moduleStatus.hidden = !data.module_disabled;
            content.dataset.moduleInactive = String(!!data.module_disabled);
            content.inert = !!data.module_disabled;
            if (!data.installed) {
                content.replaceChildren(E('p', {}, _('Установите XRay-Server во вкладке «Модули».')));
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
            const addButton = E('button', {type: 'submit', class: 'btn cbi-button-action'}, _('Добавить'));
            const addProgress = E('progress', {class: 'kedrtm-vpn-user-progress', hidden: true,
                'aria-label': _('Добавление пользователя…')});
            userControls.push(addButton);
            const form = E('form', {class: 'kedrtm-vpn-user-add', submit: event => {
                event.preventDefault();
                return apply('add', name.value, {feedback: addStatus, progress: addProgress, message: _('Пользователь добавлен')});
            }}, [name, addButton, addProgress, addStatus]);
            const list = E('div', {class: 'kedrtm-vpn-users'});
            for (const user of data.users) {
                const feedback = E('p', {class: 'kedrtm-vpn-feedback', role: 'status'});
                const progress = E('progress', {class: 'kedrtm-vpn-user-progress', hidden: true,
                    'aria-label': _('Сохранение настроек пользователя…')});
                function option(method, field, label, title) {
                    const checkbox = E('input', {type: 'checkbox', name: field});
                    checkbox.checked = user[field] === true;
                    userControls.push(checkbox);
                    checkbox.addEventListener('change', async () => {
                        const saved = await apply(method, JSON.stringify({id: user.id, [field]: checkbox.checked}),
                            {feedback, progress});
                        if (!saved) checkbox.checked = user[field] === true;
                    });
                    return E('label', {class: 'kedrtm-vpn-user-routing', title}, [checkbox, ' ', label]);
                }
                list.append(E('div', {class: 'kedrtm-vpn-user'}, [
                    E('div', {class: 'kedrtm-vpn-user-info'}, [E('strong', {}, user.name),
                        user.limits && (user.limits.expires_at || user.limits.limit_bytes) ? limitSummary(user.limits) : '',
                        user.system_proxy ? '' : option('user_egress', 'use_kedrtm', _('По правилам KedrTM'),
                            _('Применяет правила маршрутизации к новым соединениям пользователя. Требует включённого ядра KedrTM.')),
                        option('user_lan', 'allow_lan', _('Доступ к LAN'),
                            _('Разрешает доступ к роутеру и устройствам локальной сети, например 192.168.1.1.')),
                        data.system_proxy_supported ? systemExceptions.userEditor(user, data.proxies, userControls,
                            value => apply('user_proxy', value, {feedback, progress})) : '',
                        progress, feedback]), E('div', {class: 'kedrtm-vpn-user-actions'}, [
                    button(_('Ссылки'), () => showLinks(user, Boolean(data.network.subscription_host))),
                    data.limits_supported ? button(_('Лимиты'), () => showLimits(user)) : '',
                    button(_('Удалить'), () => confirmRemoval(user), 'cbi-button-remove')])
                ]));
            }
            content.replaceChildren(settings, ...(data.configured ? [E('section', {class: 'cbi-section kedrtm-vpn-card'}, [
                E('div', {class: 'kedrtm-vpn-card-header'}, E('h3', {}, _('Пользователи'))), form,
                data.system_proxy_supported ? systemExceptions.hint() :
                    data.system_proxy_supported === false ? E('small', {class: 'kedrtm-vpn-hint'},
                        _('Обновите модуль XRay-Server, чтобы назначать системные исключения.')) : '',
                data.limits_supported === false ? E('small', {class:'kedrtm-vpn-hint'},
                    _('Обновите модуль XRay-Server для поддержки сроков и лимитов трафика.')) : '', list
            ])] : []));
            updateControls();
        }
        function showError(error, feedback = status) {
            feedback.textContent = String(error.message || error);
            feedback.classList.add('error');
        }
        async function apply(method, value, {complete = draw, feedback = status, message = _('Сохранено'), progress} = {}) {
            if (busy) return false;
            busy = true;
            revision++;
            updateControls();
            if (progress) progress.hidden = false;
            feedback.textContent = _('Применение…');
            feedback.classList.remove('error');
            try {
                const title = {start: _('Включение XRay-Server'), stop: _('Выключение XRay-Server'),
                    settings: _('Сохранение настроек VPN'), certificate_save: _('Сохранение сертификата')}[method];
                const execute = async () => checked(await action(method, value));
                complete(await (title ? operation.run(title, execute) : execute()));
                feedback.textContent = message;
                return true;
            } catch (error) {
                showError(error, feedback);
                return false;
            } finally {
                if (progress) progress.hidden = true;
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
