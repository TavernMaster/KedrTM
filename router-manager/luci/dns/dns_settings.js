'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.operation_v4 as operation';
'require routermanager.dns_editor_v2 as dnsEditor';
'require routermanager.jobs_v16 as jobs';

const read = rpc.declare({nobatch:true, object:'luci.kedrtm', method:'dns_read'});
const preview = rpc.declare({nobatch:true, object:'luci.kedrtm', method:'dns_preview', params:['settings','block_quic']});
const readLimits = rpc.declare({nobatch:true, object:'luci.kedrtm', method:'core_limits_read'});
const saveLimits = rpc.declare({nobatch:true, object:'luci.kedrtm', method:'core_limits_set', params:['nofile']});
const defaults = {
    upstream: {type:'https', server:'1.1.1.1', server_port:443, path:'/dns-query'},
    bootstrap: {type:'udp', server:'1.1.1.1', server_port:53}
};
const pollInterval = 4000;

function resolver(data, role) {
    return data.settings?.[role] || defaults[role];
}

function sameResolver(a, b) {
    return a?.type === b?.type && a?.server === b?.server && dnsEditor.portNumber(a) === dnsEditor.portNumber(b) &&
        (a?.path || '/dns-query') === (b?.path || '/dns-query') &&
        (a?.tls?.server_name || '') === (b?.tls?.server_name || '');
}

return baseclass.extend({
    load: async function() {
        const [data, limits] = await Promise.all([
            read().then(jobs.checked), readLimits().then(jobs.checked)
                .catch(error => ({error:String(error.message || error)}))
        ]);
        return {...data, limits};
    },

    render: function(initial) {
        const page = this;
        let data = initial, savedLimit, pendingLimit, busySaving = false;
        let visible = false, reading = false, timer, sequence = 0;
        const editors = {
            upstream: dnsEditor.make(resolver(data,'upstream'), _('Для адресов без отдельной настройки.'), _('Протокол')),
            bootstrap: dnsEditor.make(resolver(data,'bootstrap'), _('Разрешает имя основного DNS. Укажите IPv4-адрес.'), _('Протокол'))
        };
        const limit = E('input', {type:'number', step:1, required:true, 'data-core-nofile':'value'});
        const current = E('small', {'data-core-nofile':'active'});
        const limitRow = E('div', {class:'kedrtm-settings-line', 'data-core-nofile':'section'}, [
            E('label', {}, [_('Лимит открытых файлов и сокетов'), ' ', limit]), current
        ]);
        const limitError = E('small', {class:'kedrtm-settings-error', role:'status'});
        const blockQuic = E('input', {type:'checkbox', name:'block_quic'});
        const quicRow = E('label', {class:'kedrtm-settings-quic'}, [
            blockQuic, _('Отключить QUIC для клиентов LAN')
        ]);
        blockQuic.checked = data.block_quic === true;
        quicRow.hidden = typeof data.block_quic !== 'boolean';
        const settings = E('div', {class:'kedrtm-dns-settings'}, [
            E('section', {}, [E('h3', {}, _('Ядро')), limitRow, limitError, quicRow]),
            E('section', {class:'kedrtm-settings-dns'}, [
                E('h3', {}, _('DNS')),
                E('div', {class:'kedrtm-dns-grid'}, [
                    E('section', {'data-dns-role':'upstream'}, [E('h4', {}, _('Основной DNS')), editors.upstream.node]),
                    E('section', {'data-dns-role':'bootstrap'}, [E('h4', {}, _('Bootstrap DNS')), editors.bootstrap.node])
                ])
            ])
        ]);
        const refreshError = E('small', {class:'kedrtm-settings-error', role:'status'});
        settings.append(refreshError);
        const apply = E('button', {class:'btn cbi-button-action', type:'button', 'data-edit':'dns',
            click: () => submit(false)}, _('Применить'));
        settings.tabActions = E('div', {class:'kedrtm-settings-actions'}, apply);

        const observer = jobs.observer({lock: updateControls, done: complete});
        updateLimit(data.limits);
        updateControls();
        settings.addEventListener('input', updateControls);
        settings.addEventListener('change', updateControls);

        function active() {
            return data.backend_mode === 'own' && data.core?.phase === 'active' &&
                data.core.api_ready && data.core.capture_applied;
        }

        function dnsDraft() {
            const next = {...data.settings};
            let changed = !quicRow.hidden && blockQuic.checked !== data.block_quic;
            for (const [role, editor] of Object.entries(editors)) {
                const entered = editor.read();
                if (sameResolver(entered, resolver(data, role))) continue;
                if (entered) next[role] = entered;
                else delete next[role];
                changed = true;
            }
            return changed ? next : null;
        }

        function limitDirty() {
            return savedLimit && limit.value !== String(savedLimit.nofile);
        }

        function updateControls() {
            const busy = busySaving || observer.busy();
            const dns = dnsDraft();
            for (const field of settings.querySelectorAll('input,select')) field.disabled = busy;
            apply.textContent = active() || !dns ? _('Применить') : _('Сохранить');
            apply.disabled = busy || !(dns || limitDirty());
        }

        function updateLimit(value, reset=false) {
            limitError.textContent = value.error || '';
            if (!value.error) {
                if (!limitDirty() || reset) limit.value = value.nofile;
                limit.min = value.min;
                limit.max = value.max;
                current.textContent = value.active_nofile == null ? _('Ядро выключено') :
                    _('Действующий лимит — %s').format(value.active_nofile);
                savedLimit = value;
            }
            limitRow.hidden = !savedLimit;
        }

        function accept(fresh, resetDns=false) {
            for (const [role, editor] of Object.entries(editors)) {
                const before = resolver(data, role), after = resolver(fresh, role);
                if (resetDns || !sameResolver(before, after) && sameResolver(editor.read(), before))
                    editor.set(after);
            }
            if (resetDns || quicRow.hidden || blockQuic.checked === data.block_quic)
                blockQuic.checked = fresh.block_quic === true;
            quicRow.hidden = typeof fresh.block_quic !== 'boolean';
            data = fresh;
            updateLimit(fresh.limits);
            refreshError.textContent = '';
            updateControls();
        }

        function schedule(delay=pollInterval) {
            clearTimeout(timer);
            if (visible) timer = setTimeout(poll, delay);
        }

        async function poll() {
            if (!visible || !settings.isConnected) return;
            if (reading || busySaving || observer.busy()) { schedule(); return; }
            reading = true;
            const request = sequence;
            try {
                const fresh = await page.load();
                if (visible && request === sequence) accept(fresh);
            } catch (_) {
                if (visible && request === sequence)
                    refreshError.textContent = _('Не удалось обновить настройки');
            } finally {
                reading = false;
                schedule();
            }
        }

        async function saveCore(value) {
            updateLimit(jobs.checked(await saveLimits(value)), true);
        }

        async function complete(result, progress) {
            const value = pendingLimit;
            pendingLimit = null;
            if (!['applied','saved','unchanged'].includes(result.phase)) {
                schedule(0);
                return;
            }
            ++sequence;
            let error;
            try {
                if (value != null) {
                    progress.update(_('Сохраняем лимит открытых файлов и сокетов…'));
                    await saveCore(value);
                }
            } catch (cause) {
                error = cause;
            }
            try {
                progress.update(_('Обновляем настройки…'));
                accept(await page.load(), true);
            } catch (_) {
                error ??= new Error(_('Не удалось обновить настройки.'));
            } finally {
                schedule(0);
            }
            if (error) throw error;
        }

        async function submit(confirmed) {
            if (busySaving || observer.busy()) return;
            const next = dnsDraft(), value = limitDirty() ? limit.valueAsNumber : null;
            if (value != null && (!Number.isInteger(value) || !limit.checkValidity())) {
                limitError.textContent = _('Укажите целое число от %s до %s.').format(savedLimit.min, savedLimit.max);
                return;
            }
            if (!next && value == null) return;
            const applyLive = active();
            const quicChanged = !quicRow.hidden && blockQuic.checked !== data.block_quic;
            if (applyLive && quicChanged && !confirmed) {
                ui.showModal(_('Применить настройки?'), [
                    E('p', {}, _('Ядро KedrTM перезапустится. Соединения могут переподключиться.')),
                    E('div', {class:'right'}, [
                        E('button', {class:'btn', type:'button', click:ui.hideModal}, _('Отмена')), ' ',
                        E('button', {class:'btn cbi-button-action', type:'button', click:() => {
                            ui.hideModal();
                            submit(true);
                        }}, _('Применить'))
                    ])
                ]);
                return;
            }
            busySaving = true;
            pendingLimit = null;
            ++sequence;
            limitError.textContent = '';
            updateControls();
            const progress = operation.begin(_('Применение настроек'), _('Проверяем настройки…'));
            try {
                if (next) {
                    const args = [JSON.stringify(next)];
                    if (!quicRow.hidden) args.push(blockQuic.checked);
                    const result = jobs.checked(await preview(...args));
                    if (result.base_revision !== data.revision)
                        throw new Error(_('Настройки изменились. Повторите применение после синхронизации.'));
                    if (result.changed) {
                        pendingLimit = value;
                        const changes = {settings:result.settings};
                        if (!quicRow.hidden) changes.block_quic = result.block_quic;
                        observer.start('dns', changes,
                            result.base_revision, applyLive);
                        progress.end();
                        return;
                    }
                    accept(data, true);
                }
                if (value != null) {
                    progress.update(_('Сохраняем лимит открытых файлов и сокетов…'));
                    await saveCore(value);
                }
                progress.finish(value != null ? _('Лимит сохранён.') : _('Изменений нет.'));
            } catch (error) {
                progress.choose(String(error.message || error), [_('Закрыть')]).finally(() => progress.end());
            } finally {
                busySaving = false;
                updateControls();
                schedule(0);
            }
        }

        settings.refresh = () => { visible = true; schedule(0); };
        settings.pause = () => { visible = false; ++sequence; clearTimeout(timer); };
        observer.resume();
        return settings;
    }
});
