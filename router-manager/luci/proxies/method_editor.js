'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.operation_v4 as operation';
'require routermanager.dns_editor_v1 as dnsEditor';
'require routermanager.core_proxy_fields_v5 as coreProxy';
'require routermanager.rule_icons_v13 as icons';
'require routermanager.proxy_card_v24 as proxyCard';

const preview = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_preview', params: ['id', 'settings'] });
const readProfile = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_profile_read', params: ['id'] });
const save = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_save', params: ['id', 'settings', 'revision'] });
const removePreview = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_remove_preview', params: ['id'] });
const kinds = { amnezia: 'AmneziaWG', warp: 'WARP', zapret: 'Zapret', telegram_ws: 'Telegram WS' };
const subscriptionKind = 'vless_subscription';

function reply(value) {
    if (!value || value.error) throw new Error(value && value.error || _('Операция не выполнена.'));
    return value;
}

function bounded(request) {
    let timer;
    return Promise.race([request, new Promise(function(resolve, reject) {
        timer = setTimeout(() => reject(new Error(_('Время ожидания истекло. Попробуйте ещё раз.'))), 15000);
    })]).finally(() => clearTimeout(timer));
}

function field(title, input, hint) {
    return E('label', { 'class': 'kedrtm-field' }, [E('span', {}, title), input,
        hint ? E('small', {}, hint) : E('span')]);
}

function subscriptionFields(method) {
    const url = E('input', {type: 'password', maxlength: '4096', autocomplete: 'new-password',
        placeholder: method?.subscription ? _('Ссылка сохранена') : 'https://…', 'data-field': 'subscription-url'});
    const servers = method?.subscription?.servers || [];
    const loading = servers.length ? E('progress', {'aria-label': _('Загрузка серверов подписки'),
        'data-subscription-editor-loading': 'true'}) : '';
    const node = E('div', {}, [field(_('Ссылка на VLESS-подписку'), url), loading]);
    const editors = [];
    let next = 0;
    function renderServers() {
        if (!node.isConnected) return;
        next = proxyCard.appendRows(node, servers, next, serverEditor);
        if (next < servers.length) requestAnimationFrame(renderServers);
        else loading.remove();
    }
    if (servers.length) requestAnimationFrame(renderServers);
    function serverEditor(server, index) {
        const details = E('details', {class: 'kedrtm-subscription-edit', 'data-subscription-server': server.id},
            E('summary', {}, server.label));
        details.addEventListener('toggle', function expand() {
            if (!details.open) return;
            details.removeEventListener('toggle', expand);
            editors[index] = serverFields(details, server);
        });
        return details;
    }
    function serverFields(details, server) {
        const label = E('input', {type: 'text', maxlength: '128', value: server.label, 'data-field': 'server-label'});
        const link = E('input', {type: 'password', maxlength: '16384', autocomplete: 'new-password',
            placeholder: 'vless://…', 'data-field': 'server-link'});
        const enabled = E('input', {type: 'checkbox', 'data-field': 'server-enabled'});
        enabled.checked = server.enabled;
        const reset = E('input', {type: 'checkbox', 'data-field': 'server-reset'});
        details.append(
            E('label', {class: 'kedrtm-subscription-toggle'}, [enabled, _('Использовать в балансировке')]),
            E('div', {class: 'kedrtm-form-grid'}, [field(_('Имя сервера'), label), field(_('Своя ссылка для сервера'), link)]),
            server.custom_link ? E('label', {class: 'kedrtm-subscription-toggle'}, [reset, _('Вернуть параметры подписки')]) : ''
        );
        return {server, label, link, enabled, reset};
    }
    return {node, read() {
        const address = url.value.trim();
        if (!address && !method?.subscription) throw new Error(_('Вставьте HTTPS-ссылку на подписку.'));
        const edits = editors.flatMap(({server, label, link, enabled, reset}) => {
            const edit = {};
            if (label.value.trim() !== server.label) edit.label = label.value.trim();
            if (enabled.checked !== server.enabled) edit.enabled = enabled.checked;
            if (link.value.trim() || reset.checked) edit.link = link.value.trim();
            return Object.keys(edit).length ? [{id: server.id, ...edit}] : [];
        });
        return {
            ...(address ? {url: address} : {}),
            ...(edits.length ? {servers: edits} : {})
        };
    }};
}

return baseclass.extend({
    open: function(options) {
        const method = options.method || null;
        const modules = options.modules || {};
        const name = E('input', { type: 'text', maxlength: '128', autocomplete: 'off', 'data-field': 'label' });
        name.value = method ? method.label || method.id : '';
        const choices = {...kinds};
        for (const [key, label] of Object.entries(coreProxy.labels)) {
            if (options.coreProxyKinds?.includes(key) || method?.kind === key) choices[key] = label;
        }
        if (options.coreProxyKinds?.includes(subscriptionKind) || method?.kind === subscriptionKind)
            choices[subscriptionKind] = _('VLESS-подписка');
        const available = Object.entries(choices).flatMap(([key, label]) => {
            if (method) return method.kind === key ? [{key, label, active: true}] : [];
            const required = Object.hasOwn(kinds, key) ? [key] :
                ['anytls', 'ssh'].includes(key) ? ['xray-rust', 'compat'] : ['xray-rust'];
            if (required.some(id => modules[id] === undefined)) return [];
            return [{key, label, active: required.every(id => modules[id] === true)}];
        });
        if (!available.length) {
            ui.showModal(_('Добавить прокси'), [
                E('p', {}, _('Установите нужный модуль во вкладке «Модули».')),
                E('button', {type: 'button', class: 'btn', click: ui.hideModal}, _('Закрыть'))
            ]);
            return;
        }
        const firstActive = available.find(item => item.active)?.key || '';
        const kind = E('select', { 'data-field': 'kind' }, [
            ...(firstActive ? [] : [E('option', {value: '', disabled: ''}, _('Выберите активный метод'))]),
            ...available.map(({key, label, active}) => E('option', {value: key,
                ...(active ? {} : {disabled: '', title: _('Модуль выключен')})}, label))
        ]);
        kind.value = firstActive;
        kind.disabled = !!method;
        const autostart = E('input', { type: 'checkbox', 'data-field': 'autostart' });
        autostart.checked = !!(method && method.autostart);
        const specific = E('div', { 'class': 'kedrtm-method-fields' });
        const status = E('p', { 'class': 'kedrtm-form-status', 'role': 'status' });
        let revision = options.revision;
        let controls = {}, sequence = 0, closed = false, checking = false, writing = false, saveLocked = false;
        let loadingProfile = false, savingIcon = false, fileRead = null;
        function refreshControls() {
            saveButton.disabled = !kind.value || !!(loadingProfile || fileRead || checking || writing || saveLocked || savingIcon);
            cancelButton.disabled = writing || savingIcon;
            if (iconFields) iconFields.inert = checking || writing || saveLocked;
        }
        function changed() {
            sequence++;
            status.textContent = '';
        }
        function loadProfile() {
            const progress = E('progress', {'aria-label': status.textContent});
            specific.appendChild(progress);
            return bounded(readProfile(method.id)).then(reply).finally(() => progress.remove());
        }
        function close() {
            if (writing) return;
            closed = true; sequence++;
            controls = {};
            specific.replaceChildren();
            ui.hideModal();
        }
        function renderFields() {
            changed(); fileRead = null; controls = {}; specific.replaceChildren();
            if (!kind.value) {
                note.textContent = _('Включите нужный модуль во вкладке «Модули».');
                autostartField.style.display = 'none';
                refreshControls();
                return;
            }
            const isCoreProxy = coreProxy.has(kind.value);
            const subscription = kind.value === subscriptionKind;
            autostartField.style.display = isCoreProxy || subscription ? 'none' : '';
            name.placeholder = subscription ? _('VLESS-подписка') : '';
            note.textContent = isCoreProxy || subscription ? _('Назначьте прокси правилу и нажмите «Применить» на вкладке «Прокси».') +
                (coreProxy.tcpOnly(kind.value) ? ' ' + _('Для UDP используется следующий доступный маршрут по правилам распределения.') : '') : legacyNote;
            if (subscription) {
                controls.subscription = subscriptionFields(method);
                specific.appendChild(controls.subscription.node);
            } else if (isCoreProxy) {
                const proxy = coreProxy.make(kind.value, method ? true : modules.compat);
                controls.proxy = proxy;
                specific.appendChild(proxy.node);
                function updateProxyControls() {
                    const separate = proxy.usesXray() || method?.kind === 'vless' && method.socks_port;
                    autostartField.style.display = separate ? '' : 'none';
                    if (separate) note.textContent = _('Запустите VLESS на вкладке «Прокси», затем назначьте его правилу и нажмите «Применить».');
                    else note.textContent = _('Назначьте прокси правилу и нажмите «Применить» на вкладке «Прокси».') +
                        (coreProxy.tcpOnly(kind.value) ? ' ' + _('Для UDP используется следующий доступный маршрут по правилам распределения.') : '');
                }
                proxy.node.addEventListener('change', updateProxyControls);
                updateProxyControls();
                if (method?.credential_configured) {
                    loadingProfile = true;
                    proxy.node.inert = true;
                    status.textContent = _('Загрузка настроек…');
                    loadProfile().then(result => {
                        if (closed || controls.proxy !== proxy) return;
                        if (result.revision !== revision || !result.proxy)
                            throw new Error(_('Список методов изменился. Закройте окно и обновите список.'));
                        proxy.fill(result.proxy, result.saved_secrets);
                        updateProxyControls();
                        loadingProfile = false;
                        proxy.node.inert = false;
                        status.textContent = '';
                        refreshControls();
                    }).catch(error => {
                        if (!closed && controls.proxy === proxy)
                            status.textContent = _('Не удалось загрузить настройки. ') + String(error.message || error);
                    });
                }
            } else if (kind.value === 'amnezia') {
                const file = E('input', { type: 'file', accept: '.conf,text/plain', 'data-field': 'profile' });
                const text = E('textarea', { rows: 13, maxlength: '65536', spellcheck: 'false', autocomplete: 'off',
                    autocapitalize: 'off', wrap: 'off', 'data-field': 'profile-text', style: 'width:100%;min-width:0' });
                controls.profile = text;
                controls.originalProfile = '';
                specific.append(field(_('Конфигурация AmneziaWG'), text, method ?
                    _('Редактируйте как обычный текст. <saved> сохраняет текущий ключ. Чтобы сменить ключ, вставьте новый в эту строку.') :
                    _('Вставьте текст конфигурации или откройте файл .conf.')),
                    field(_('Открыть файл .conf'), file));
                file.addEventListener('change', async function(event) {
                    event.stopPropagation();
                    const selected = file.files?.[0];
                    if (!selected) return;
                    changed();
                    const token = sequence;
                    const attempt = {};
                    fileRead = attempt;
                    refreshControls();
                    try {
                        if (selected.size > 65536) throw new Error(_('Файл должен быть не больше 64 КБ.'));
                        const raw = await selected.text();
                        if (!closed && token === sequence && controls.profile === text) text.value = raw;
                    } catch (error) {
                        if (!closed && token === sequence) status.textContent = String(error.message || error);
                    } finally {
                        if (fileRead === attempt) {
                            file.value = '';
                            fileRead = null;
                            if (!closed) refreshControls();
                        }
                    }
                });
                if (method?.credential_configured) {
                    loadingProfile = true;
                    text.disabled = file.disabled = true;
                    status.textContent = _('Загрузка конфигурации…');
                    loadProfile().then(function(result) {
                        if (closed || controls.profile !== text) return;
                        if (result.revision !== revision || typeof result.profile !== 'string')
                            throw new Error(_('Список методов изменился. Закройте окно и обновите список.'));
                        text.value = result.profile;
                        controls.originalProfile = text.value;
                        status.textContent = '';
                    }).catch(function(error) {
                        if (!closed && controls.profile === text) status.textContent = _('Не удалось загрузить конфигурацию. ') + String(error.message || error);
                    }).finally(function() {
                        if (!closed && controls.profile === text) {
                            loadingProfile = false;
                            text.disabled = file.disabled = false;
                            refreshControls();
                        }
                    });
                }
            } else if (kind.value === 'warp') {
                const license = E('input', { type: 'password', maxlength: '256', autocomplete: 'new-password', 'data-field': 'license' });
                const clear = E('input', { type: 'checkbox', 'data-field': 'clear-license' });
                const mtu = E('input', { type: 'number', min: '576', max: '65535', 'data-field': 'mtu' });
                mtu.value = method && method.mtu || 1280;
                const sni = E('input', { type: 'text', maxlength: '253', autocomplete: 'off', 'data-field': 'sni' });
                sni.value = method && method.sni || '';
                const bootstrap = E('select', { 'data-field': 'bootstrap' }, [E('option', { value: 'direct' }, 'DIRECT'),
                    ...(options.methods || []).filter(item => ['amnezia', 'warp'].includes(item.kind) && (!method || item.id !== method.id))
                        .map(item => E('option', { value: item.id }, item.label || item.id))]);
                bootstrap.value = method && method.bootstrap_method || 'direct';
                controls = { license, clear, mtu, sni, bootstrap };
                specific.appendChild(field(_('Лицензионный ключ WARP+'), license,
                    method ? _('Пустое поле сохраняет текущий ключ. Ключ не показывается повторно.') : _('Необязательно. Без ключа используется бесплатный WARP.')));
                if (method) specific.appendChild(field(_('Удалить сохранённый лицензионный ключ'), clear));
                specific.appendChild(E('div', { 'class': 'kedrtm-form-grid' }, [field(_('MTU'), mtu), field(_('TLS SNI'), sni, _('Пустое поле — стандартное имя WARP.'))]));
                specific.appendChild(field(_('Регистрация и лицензия через'), bootstrap,
                    _('Если API Cloudflare недоступен напрямую, выберите уже подключённый туннель. Это не меняет путь трафика самого WARP.')));
            } else if (kind.value === 'zapret') {
                specific.appendChild(E('p', {class: 'kedrtm-form-note'}, _('Подбор стратегии находится в карточке Zapret внутри правила.')));
            } else {
                const fallback = E('select', { 'data-field': 'fallback' }, [E('option', { value: 'direct' }, 'DIRECT'),
                    ...(options.methods || []).filter(item => item.kind !== 'telegram_ws').map(item =>
                        E('option', { value: item.id }, item.label || item.id))]);
                fallback.value = method && method.fallback || 'direct'; controls = { fallback };
                specific.appendChild(field(_('Остальной трафик'), fallback,
                    _('Выберите маршрут для UDP, звонков и соединений, которые не поддерживаются Telegram WS.')));
                const underlay=E('select',{'data-field':'underlay'},[E('option',{value:'direct'},'DIRECT'),
                    ...(options.methods||[]).filter(item=>['amnezia','warp'].includes(item.kind)).map(item=>E('option',{value:item.id},item.label||item.id))]);
                underlay.value=method&&method.underlay||'direct';controls.underlay=underlay;
                specific.appendChild(field(_('Соединение Telegram WS'),underlay,
                    _('Путь самого WebSocket/HTTP2 к Telegram и Cloudflare. Выбранный туннель должен быть запущен; запасной маршрут настраивается отдельно.')));
                const overrides=E('textarea',{rows:3,spellcheck:'false','data-field':'dc_ips',placeholder:'4=149.154.167.220'});
                overrides.value=Object.entries(method&&method.dc_ips||{}).map(item=>item[0]+'='+item[1]).join('\n');
                controls.dc_ips=overrides;
                specific.appendChild(field(_('Адреса дата-центров'),overrides,
                    _('Необязательно. По одной записи DC=IPv4 на строку. Остальные адреса определяются автоматически.')));
            }
            if(kind.value!=='telegram_ws'){
                controls.dns=dnsEditor.make(method&&method.dns);
                specific.appendChild(controls.dns.node);
            }
            refreshControls();
        }
        async function settings() {
            const values = { label: name.value, kind: kind.value, autostart: autostart.checked };
            if (controls.subscription) {
                values.label = name.value.trim() || _('VLESS-подписка');
                values.autostart = false;
                Object.assign(values, controls.subscription.read());
            } else if (controls.proxy) {
                values.autostart = !!(controls.proxy.usesXray() || method?.kind === 'vless' && method.socks_port) && autostart.checked;
                values.proxy = controls.proxy.read();
            } else if (kind.value === 'amnezia') {
                const profile = controls.profile.value;
                if (!method || profile !== controls.originalProfile) {
                    if (!profile.trim()) throw new Error(_('Введите конфигурацию AmneziaWG.'));
                    if (new TextEncoder().encode(profile).length > 65536) throw new Error(_('Конфигурация должна быть не больше 64 КБ.'));
                    values.profile = profile;
                }
            } else if (kind.value === 'warp') {
                if (!method || controls.license.value || controls.clear.checked)
                    values.license = controls.clear.checked ? '' : controls.license.value;
                if (values.license !== undefined) {
                    values.license = values.license.trim();
                    if (values.license && !/^[A-Za-z0-9]{8}-[A-Za-z0-9]{8}-[A-Za-z0-9]{8}$/.test(values.license))
                        throw new Error(_('Ключ WARP+ должен содержать три группы по 8 букв или цифр через дефис.'));
                }
                values.mtu = Number(controls.mtu.value); values.sni = controls.sni.value.trim();
                values.bootstrap_method = controls.bootstrap.value;
            } else if (kind.value !== 'zapret') {
                values.fallback = controls.fallback.value;values.underlay=controls.underlay.value;values.dc_ips={};
                for(const line of controls.dc_ips.value.split(/\r?\n/).map(value=>value.trim()).filter(Boolean)){
                    const match=line.match(/^(0|[1-5]|203)\s*=\s*(\S+)$/);
                    if(!match||Object.prototype.hasOwnProperty.call(values.dc_ips,match[1]))throw new Error(_('Укажите DC=IPv4 без повторяющихся номеров.'));
                    values.dc_ips[match[1]]=match[2];
                }
            }
            if(controls.dns)values.dns=controls.dns.read();
            return JSON.stringify(values);
        }
        const cancelButton = E('button', {type: 'button', class: 'btn', 'data-kedrtm-dismiss': 'true', click: close}, _('Отмена'));
        const saveButton = E('button', {type: 'button', class: 'btn cbi-button-action', 'data-save-method': 'true', click: async function() {
            if (closed || saveButton.disabled) return;
            checking = true;
            refreshControls();
            const token = sequence;
            const id = method?.id || '';
            const subscription = kind.value === subscriptionKind;
            status.textContent = _('Проверка…');
            const progress = operation.begin(_('Сохранение прокси'), status.textContent);
            try {
                const candidate = await settings();
                if (closed || token !== sequence) return;
                const checked = subscription ? {base_revision: revision} : reply(await bounded(preview(id, candidate)));
                if (closed || token !== sequence) return;
                if (checked.base_revision !== revision)
                    throw new Error(_('Список методов изменился. Закройте окно и обновите список.'));
                writing = true;
                refreshControls();
                fields.inert = true;
                status.textContent = subscription ? _('Проверка подписки…') : _('Сохранение…');
                progress.update(status.textContent);
                const response = await bounded(save(id, candidate, checked.base_revision));
                if (response?.error) writing = false;
                const result = reply(response);
                if (!result.saved) throw new Error(_('Сохранение не подтверждено.'));
                writing = false;
                progress.end();
                close();
                options.onSaved(result);
            } catch (error) {
                if (closed || token !== sequence) return;
                // A missing response to a write can mean that it committed.
                saveLocked = writing;
                status.textContent = (saveLocked ?
                    _('Результат сохранения не подтверждён. Обновите список перед повторной попыткой. ') : '') +
                    String(error.message || error);
            } finally {
                progress.end();
                checking = writing = false;
                fields.inert = saveLocked;
                if (!closed) refreshControls();
            }
        } }, _('Сохранить'));
        const resource = method?.interface ? field(_('Имя интерфейса'),
            E('code', {'data-method-interface': 'true'}, method.interface)) :
            method?.socks_port ? field(_('Адрес SOCKS5'), E('code', {}, '127.0.0.1:' + method.socks_port)) :
            method?.queue_num != null ? field(_('Очередь NFQUEUE'), E('code', {}, String(method.queue_num))) : '';
        const autostartField = field(_('Автозапуск при подключении метода'), autostart);
        const legacyNote = method && !method.managed ?
            _('Изменённые параметры будут сохранены. Работающее подключение продолжит использовать прежние параметры; применение изменений пока недоступно.') :
            method ? _('Настройки транспорта вступят в силу после перезапуска метода. DNS применяется вместе с маршрутизацией KedrTM.') :
                _('Сохраните метод, затем запустите его. Правила назначаются отдельно.');
        const note = E('p', {'class': 'kedrtm-form-note'});
        const iconFields = method ? icons.iconEditor('proxy', method, {
            onSaved: options.onIconSaved,
            onBusy(value) { savingIcon = value; refreshControls(); }
        }) : '';
        const fields = E('div', {}, [
            E('div', { 'class': 'kedrtm-form-grid' }, [field(_('Название'), name), field(_('Способ обхода'), kind)]),
            iconFields, resource, specific, autostartField, note
        ]);
        const form = E('div', { 'class': 'kedrtm-method-editor' }, [fields,
            status, E('div', { 'class': 'kedrtm-form-actions' }, [cancelButton, saveButton])]);
        function settingsChanged(event) {
            if (!iconFields || !iconFields.contains(event.target)) changed();
        }
        form.addEventListener('input', settingsChanged); form.addEventListener('change', settingsChanged);
        kind.addEventListener('change', renderFields); renderFields();
        ui.showModal(method ? _('Редактировать прокси') : _('Добавить метод'), [form]);
        name.focus();
    },
    remove: function(options) {
        const labels = { fallback: _('Другой метод использует его как запасной маршрут.'),
            system_exception: _('Сначала отключите системное исключение для этого прокси.'),
            catalog_download: _('Через него загружается правило.'),
            interface_exists: _('Сетевой интерфейс ещё настроен или подключён.'),
            listener_exists: _('Порты метода ещё заняты работающим процессом.'),
            runtime_active: _('С прокси выполняется другая операция. Дождитесь её завершения.'),
            foreign_instance: _('Процессом прокси управляет другая служба.'),
            bootstrap: _('Этот метод используется для регистрации другого WARP.'),
            underlay: _('Этот метод используется для соединения Telegram WS.') };
        const status = E('p', { role: 'status' }, _('Проверка использования…'));
        const progress = E('progress', {'aria-label': _('Проверка использования прокси')});
        const close = E('button', { type: 'button', 'class': 'btn', click: ui.hideModal }, _('Отмена'));
        const id = options.method.id;
        let active = true;
        const button = E('button', { type: 'button', 'class': 'btn cbi-button-remove', disabled: 'disabled', click: function() {
            if (!active || button.disabled) return;
            active = false;
            ui.hideModal();
            options.onRemove(id, options.revision);
        } }, _('Удалить'));
        close.addEventListener('click', () => { active = false; });
        ui.showModal(_('Удалить прокси?'), [E('p', {}, options.method.label || options.method.id), status, progress,
            E('div', { 'class': 'kedrtm-form-actions' }, [close, button])]);
        bounded(removePreview(id)).then(reply).then(function(result) {
            if (!active) return;
            if (result.revision !== options.revision) throw new Error(_('Список методов изменился. Обновите страницу.'));
            const plan = result.cascade;
            if (!plan) throw new Error(_('Обновите страницу и повторите проверку.'));
            if (plan.blockers.length) {
                status.textContent = plan.blockers.map(key => labels[key] || _('Прокси ещё используется.')).join(' ');
                return;
            }
            const effects = [];
            if (plan.rules) effects.push(_('Прокси будет отключён от всех назначенных правил.'));
            if (plan.stop) effects.push(_('Клиент будет остановлен, если он запущен.'));
            effects.push(_('Настройки прокси будут удалены.'));
            status.textContent = effects.join(' ');
            button.disabled = false;
        }).catch(function(error) { if (active) status.textContent = String(error.message || error); })
            .finally(() => progress.remove());
    }
});
