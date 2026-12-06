'use strict';
'require baseclass';
'require rpc';
'require routermanager.jobs_v16 as jobs';

const read = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'routing_read'});
const initialize = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'initialize'});
const load = () => read().then(jobs.checked);

return baseclass.extend({
    load,
    render(model, options = {}) {
        const canWrite = L.hasViewPermission();
        const country = E('select', {'aria-label': _('Страна или территория')});
        const action = E('select', {'aria-label': _('Действие')});
        const save = E('button', {type: 'submit', class: 'btn cbi-button-action'});
        const table = E('div');
        const notice = E('p', {class: 'kedrtm-rule-operation', role: 'status'});
        const form = E('form', {class: 'kedrtm-geoip-form'}, [country, action, save]);
        const root = E('section', {class: 'kedrtm-geoip'}, [
            E('h2', {}, _('Правила GeoIP')),
            E('p', {}, _('Блокировка страны применяется первой. Прокси по стране используется, если обычные правила не совпали.')),
            form, notice, table
        ]);
        let names;
        try {
            names = new Intl.DisplayNames(document.documentElement.lang || navigator.language, {type: 'region'});
        } catch (_) {}
        function name(code) {
            const iso = code.toUpperCase();
            const label = names?.of(iso);
            return label && label !== iso ? label + ' (' + iso + ')' : iso;
        }
        function active() {
            return model.core?.phase === 'active' && model.core.api_ready && model.core.capture_applied;
        }
        const configured = () => model.geoip_rules || [];
        const proxies = () => (model.methods || []).filter(method => method.id !== 'direct' && method.kind !== 'telegram_ws');
        const available = method => method.enabled !== false && !method.module_disabled;
        let initializing = false;
        function controls() {
            const busy = initializing || observer.busy();
            form.inert = table.inert = busy;
            country.disabled = busy || !canWrite;
            action.disabled = save.disabled = country.disabled || !country.value;
            if (!save.disabled && action.value !== 'block')
                save.disabled = !proxies().some(method => 'proxy:' + method.id === action.value && available(method));
            root.setAttribute('aria-busy', String(busy));
            options.onSaveProgress?.(busy);
        }
        function selectCountry() {
            const row = configured().find(item => item.country === country.value);
            action.value = row?.action === 'route' && proxies().some(method => method.id === row.method)
                ? 'proxy:' + row.method : 'block';
            save.textContent = row ? _('Сохранить') : _('Добавить');
            controls();
        }
        function draw() {
            const selected = country.value;
            const codes = [...(model.geoip_countries || [])].sort((a, b) => name(a).localeCompare(name(b)));
            country.replaceChildren(E('option', {value: ''}, _('Выберите страну')),
                ...codes.map(code => E('option', {value: code}, name(code))));
            country.value = codes.includes(selected) ? selected : '';
            const methods = proxies();
            action.replaceChildren(E('option', {value: 'block'}, _('Блокировать')),
                ...methods.map(method => E('option', {value: 'proxy:' + method.id, disabled: !available(method) || null},
                    _('Через прокси') + ' · ' + (method.label || method.id))));
            const rows = [...configured()].sort((a, b) => name(a.country).localeCompare(name(b.country)));
            table.replaceChildren(rows.length ? E('table', {class: 'table'}, [
                E('thead', {}, E('tr', {class: 'tr table-titles'}, [
                    E('th', {class: 'th', scope: 'col'}, _('Страна или территория')),
                    E('th', {class: 'th', scope: 'col'}, _('Действие')),
                    E('th', {class: 'th', scope: 'col'}, _('Управление'))
                ])),
                E('tbody', {}, rows.map(row => {
                    const method = methods.find(item => item.id === row.method);
                    return E('tr', {class: 'tr'}, [
                        E('td', {class: 'td'}, name(row.country)),
                        E('td', {class: 'td'}, row.action === 'block' ? _('Блокировать') :
                            (method?.label || row.method) + (method && available(method) ? '' : ' · ' + _('Недоступен'))),
                        E('td', {class: 'td kedrtm-geoip-actions'}, canWrite ? [
                            E('button', {type: 'button', class: 'btn', click: () => {
                                country.value = row.country;
                                selectCountry();
                                action.focus();
                            }}, _('Изменить')),
                            E('button', {type: 'button', class: 'btn cbi-button-negative',
                                click: () => submit({country: row.country, action: 'remove'})}, _('Удалить'))
                        ] : [])
                    ]);
                }))
            ]) : E('p', {}, _('Правил по странам пока нет.')));
            selectCountry();
        }
        const observer = jobs.observer({
            lock: controls,
            async done(value) {
                model = await load();
                options.onSnapshot?.(model);
                draw();
                return {
                    geoip_source_unavailable: _('Не удалось загрузить список GeoIP из MetaCubeX. Правила сохранены в прежнем виде.'),
                    geoip_proxy_unavailable: _('Выбранный прокси недоступен. Выберите работающий прокси.')
                }[value.reason];
            }
        });
        async function submit(args) {
            if (!canWrite || initializing || observer.busy()) return;
            if (!model.revision) {
                initializing = true;
                controls();
                notice.textContent = _('Подготавливаем настройки…');
                try {
                    await initialize().then(jobs.checked);
                    model = await load();
                } catch (error) {
                    notice.textContent = String(error.message || error);
                    return;
                } finally {
                    initializing = false;
                    controls();
                }
            }
            notice.textContent = '';
            observer.start('geoip', args, model.revision, active());
        }
        country.addEventListener('change', selectCountry);
        action.addEventListener('change', controls);
        form.addEventListener('submit', event => {
            event.preventDefault();
            const args = {country: country.value, action: 'block'};
            if (action.value.startsWith('proxy:')) {
                args.action = 'route';
                args.method = action.value.slice('proxy:'.length);
            }
            if (!save.disabled) submit(args);
        });
        root.refresh = async snapshot => {
            if (initializing || observer.busy()) return;
            try {
                model = snapshot ?? await load();
                notice.textContent = '';
                draw();
            } catch (error) {
                notice.textContent = String(error.message || error);
            }
        };
        draw();
        observer.resume();
        return root;
    }
});
