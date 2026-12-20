'use strict';
'require baseclass';
'require rpc';
'require request';
'require routermanager.journal.app_v3 as panel';

// L.resource() does not append the package version as L.require() does.
function resource(path) {
    const href = L.resource(path);
    const version = L.env?.resource_version;
    return version ? href + '?v=' + encodeURIComponent(version) : href;
}

const query = rpc.declare({
    object: 'luci.kedrtm-journal',
    method: 'query',
    params: ['tab', 'params']
});
const probeStatus = rpc.declare({
    object: 'luci.kedrtm', method: 'route_probe_status', params: ['catalog']
});

return baseclass.extend({
    load: function() {
        return request.get(resource('routermanager/journal/dashboard_v1.html'));
    },
    stylesheet: function() {
        return resource('routermanager/journal/style_v2.css');
    },
    render: function(response, initialFilter, decorateRule) {
        const root = E('div', { 'class': 'router-panel' });
        root.innerHTML = response.text();
        const controls = root.querySelector('.panel-header .top-actions');
        if (controls) {
            controls.classList.add('kedrtm-journal-actions');
            root.tabActions = controls;
        }
        const style = E('link', { rel: 'stylesheet', href: this.stylesheet() });
        const failures = E('section', {class: 'kedrtm-journal-probe-failures'});
        root.prepend(style, failures);
        let filter, started = false;
        function selectFailed() {
            for (const id of ['search', 'device', 'route', 'protocol', 'collection'])
                root.querySelector('#' + id).value = '';
            root.querySelector('#connection_state').value = 'failed';
            root.querySelector('#since').value = '21600';
            root.querySelector('[data-tab=connections]')?.click();
        }
        root.setFailureFilter = function(value) {
            filter = value;
            failures.hidden = !value;
            if (!value) {
                failures.replaceChildren();
                if (started) {
                    const state = root.querySelector('#connection_state');
                    state.value = '';
                    state.dispatchEvent(new Event('change'));
                }
                return;
            }
            const header = E('div', {class: 'kedrtm-chain-actions'}, [
                E('strong', {}, _('Сбои запросов') + ' · ' + (value.catalogName || value.catalog) +
                    ' · ' + (value.proxyName || value.method)),
                E('button', {class: 'btn', type: 'button', click: () => root.setFailureFilter(null)}, _('Снять фильтр'))
            ]);
            const details = E('div');
            failures.replaceChildren(header, details);
            probeStatus(value.catalog).then(result => {
                if (filter !== value) return;
                const rows = result?.catalogs?.[value.catalog]?.[value.method]?.failures || [];
                const stages = {
                    dns: _('DNS клиентского соединения'),
                    tcp_connect: _('Открытие клиентского TCP-соединения'),
                    first_response_timeout: _('Таймаут первого ответа клиенту'),
                    first_response_closed: _('Клиентское соединение закрыто до первого ответа'),
                    reserve_check: _('Проверка пути к адресу клиента')
                };
                if (rows.length) {
                    const labels = rows.map(row => {
                        const parts = [new Date(row.time * 1000).toLocaleTimeString(), row.address];
                        if (stages[row.stage]) parts.push(stages[row.stage]);
                        if (row.shared) parts.push(_('Цель не ответила через проверенные маршруты'));
                        return E('li', {}, parts.join(' · '));
                    });
                    details.append(E('p', {}, _('Последние сбои соединений и проверок')), E('ul', {}, labels));
                }
            }).catch(() => {});
            if (started) selectFailed();
        };
        root.setFailureFilter(initialFilter);
        const transport = async function(tab, parameters) {
            const argumentsObject = Object.fromEntries(parameters);
            if (filter && tab === 'connections') Object.assign(argumentsObject, {
                rule_tag: 'catalog-' + filter.catalog, method_tag: 'method-' + filter.method,
                connection_state: 'failed', route: '', collection: '', scope: 'all'
            });
            const data = await query(tab, JSON.stringify(argumentsObject));
            if (data.error) throw new Error(data.error);
            return {
                ok: true,
                json: async function() { return data; },
                blob: async function() { return new Blob([data.csv], { type: 'text/csv;charset=utf-8' }); }
            };
        };
        requestAnimationFrame(function() {
            panel.start(root, transport, controls, decorateRule);
            started = true;
            if (filter) selectFailed();
        });
        return root;
    },
    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
