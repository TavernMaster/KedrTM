'use strict';
'require baseclass';
'require rpc';
'require ui';

const readModules = rpc.declare({object: 'luci.kedrtm', method: 'modules_read', nobatch: true});
const changeModule = rpc.declare({object: 'luci.kedrtm', method: 'module_action',
    params: ['module', 'action', 'version'], nobatch: true});

const labels = {
    'xray-rust': ['xray-rust', _('VLESS, VMess, Trojan и другие прокси')],
    telegram_ws: ['Telegram WS', _('Транспорт Telegram через WebSocket')],
    amnezia: ['AmneziaWG', _('Туннели AmneziaWG')],
    zapret: ['Zapret', _('Обработка трафика через NFQUEUE')],
    warp: ['WARP', _('Клиент WARP через usque')],
    compat: [_('Расшир. протоколы'), '']
};
const extraProtocols = ['AnyTLS', _('SSH-прокси'), 'ShadowTLS v3', _('VMess с AlterID > 0')];
const actions = {
    install: _('Установить'), update: _('Обновить'),
    remove: _('Удалить')
};

function bytes(value) {
    if (typeof value !== 'number') return '—';
    if (value < 1024) return _('%s Б').format(value);
    if (value < 1048576) return _('%s КиБ').format((value / 1024).toFixed(1));
    return _('%s МиБ').format((value / 1048576).toFixed(1));
}

function verify(reply) {
    if (!reply || reply.error) throw new Error(reply?.error || _('Пустой ответ KedrTM'));
    return reply;
}

function button(text, click, disabled, title) {
    const node = E('button', {type: 'button', class: 'btn', click}, text);
    node.disabled = Boolean(disabled);
    if (title) node.title = title;
    return node;
}

function busy(job) {
    return ['queued', 'running'].includes(job?.phase);
}

function meter(label) {
    const used = E('progress', {hidden: true, 'aria-label': label});
    const percent = E('strong');
    const caption = E('small');
    return {
        node: E('section', {class: 'kedrtm-module-meter'}, [
            E('div', {class: 'kedrtm-module-meter-title'}, [E('span', {}, label), percent]), used, caption]),
        update(total, current, free = total - current) {
            const known = total > 0 && Number.isFinite(current);
            used.hidden = !known;
            const share = known ? Math.min(100, Math.max(0, current / total * 100)) : 0;
            used.max = 100;
            used.value = share;
            used.dataset.tone = share > 90 ? 'critical' : share > 80 ? 'warning' : 'normal';
            percent.textContent = known ? share.toLocaleString(undefined, {maximumFractionDigits: 1}) + '%' : '—';
            caption.textContent = known ? _('Занято %s из %s · Свободно %s').format(bytes(current), bytes(total), bytes(free)) : _('Нет данных');
        }
    };
}

function render(initial, options = {}) {
    const feedback = E('div', {class: 'kedrtm-modules-feedback', role: 'status'});
    const diskMeter = meter(_('Диск'));
    const ramMeter = meter(_('Оперативная память'));
    const cards = E('div', {class: 'kedrtm-modules-grid'});
    const node = E('section', {class: 'kedrtm-modules'}, [
        E('div', {class: 'kedrtm-modules-storage'}, [diskMeter.node, ramMeter.node]), cards
    ]);
    node.tabActions = feedback;
    let state = initial, pending = false, visible = false, timer, lastError = '',
        readError = initial.error || '', indexError = '', loadSequence = 0;

    function active() {
        return pending || busy(state.job);
    }

    function announce() {
        let jobError = state.job?.phase === 'failed' ? state.job.error || _('Ошибка операции') : '';
        if (jobError === 'APK package database is busy. Try again when the other operation finishes.')
            jobError = _('База пакетов APK занята. Повторите операцию, когда она освободится.');
        const indexFailed = ['failed', 'interrupted'].includes(state.index?.phase);
        const error = lastError || readError || (active() ? '' : jobError) ||
            (indexFailed ? _('Ошибка обновления репозиториев') : indexError);
        const message = error || (active() ? _('Операция с модулем…') :
            state.job?.phase === 'interrupted' ? _('Операция прервана') :
                busy(state.index) ? _('Обновление репозиториев…') : '');
        feedback.classList.toggle('error', Boolean(error));
        if (feedback.textContent !== message) feedback.textContent = message;
        feedback.title = error && indexFailed && !lastError && !readError && !jobError
            ? state.index.error || message : message;
    }

    function draw() {
        announce();
        cards.replaceChildren(...state.modules.map(function(row) {
            const [label, summary] = labels[row.id] || [row.id, ''];
            const current = row.installed;
            const candidate = row.available;
            const currentSize = current?.['installed-size'];
            const nextSize = candidate?.['installed-size'] ?? row.release_bytes;
            const disk = current && row.upgrade && currentSize !== nextSize
                ? _('%s → %s').format(bytes(currentSize), bytes(nextSize))
                : bytes(current ? currentSize : nextSize);
            const dependencies = row.id === 'compat' ? ['xray-rust'] : (row.dependencies || []);
            const dependencySizes = [
                row.dependency_bytes ? _('%s установлено').format(bytes(row.dependency_bytes)) : '',
                row.additional_dependency_bytes ? _('%s потребуется').format(bytes(row.additional_dependency_bytes)) : ''
            ].filter(Boolean);
            const updateBlock = row.in_use ? _('Остановите методы и примените маршрутизацию.') : '';
            const removeBlock = updateBlock || (row.configured ? _('Остановите методы модуля.') : '');
            const controls = [];
            if (!current) {
                controls.push(button(actions.install, () => submit(row.id, 'install', candidate?.version),
                    active() || !candidate, candidate ? '' : _('Пакет отсутствует в подключённых репозиториях APK.')));
            } else {
                if (row.upgrade) controls.push(button(actions.update,
                    () => submit(row.id, 'update', candidate.version), active() || !!updateBlock, updateBlock));
                controls.push(button(actions.remove, () => {
                    if (removeBlock) explainRemoval(label, removeBlock);
                    else confirmRemove(row.id, label);
                }, active(), removeBlock));
            }
            const details = [
                [_('Диск'), disk],
                [_('ОЗУ'), _('≈ %s–%s МиБ').format(...row.ram_mib)],
                [_('Зависимости'), [
                    dependencies.length ? dependencies.join(', ') : _('Нет'),
                    dependencySizes.length ? E('small', {class: 'kedrtm-module-dependency-size'}, dependencySizes.join(' · ')) : ''
                ]]
            ];
            const status = current
                ? E('span', {class: 'kedrtm-module-status ' + (row.ready ? 'kedrtm-module-ready' : '')},
                    row.ready ? current.version : _('Восстановите пакет'))
                : E('span', {class: 'kedrtm-module-dot', role: 'img',
                    title: _('Не установлен'), 'aria-label': _('Не установлен')});
            return E('article', {class: 'cbi-section kedrtm-module-card', 'data-module': row.id}, [
                E('div', {class: 'kedrtm-module-title'}, [
                    E('h3', {}, label), status
                ]),
                summary ? E('p', {class: 'kedrtm-module-summary'}, summary) : '',
                row.id === 'compat' ? E('ul', {class: 'kedrtm-module-protocols'},
                    extraProtocols.map(protocol => E('li', {}, protocol))) : '',
                E('dl', {class: 'kedrtm-module-size'}, details.flatMap(([term, value]) =>
                    [E('dt', {}, term), E('dd', {}, value)])),
                row.upgrade ? E('p', {class: 'kedrtm-module-note'}, _('Доступна %s').format(candidate.version)) : '',
                !current && !candidate && !busy(state.index)
                    ? E('p', {class: 'kedrtm-module-note'}, _('Нет в репозиториях')) : '',
                E('div', {class: 'kedrtm-module-actions'}, controls)
            ]);
        }));
    }

    function updateMeters() {
        diskMeter.update(state.disk_total_bytes, state.disk_used_bytes, state.disk_free_bytes);
        ramMeter.update(state.ram_total_bytes, state.ram_used_bytes);
    }

    async function refresh() {
        clearTimeout(timer);
        if (!visible || pending) return;
        const sequence = ++loadSequence;
        try {
            const reply = verify(await readModules());
            if (!visible || sequence !== loadSequence) return;
            if (!Array.isArray(reply.modules)) throw new Error(_('Неверный список модулей.'));
            readError = '';
            const redraw = busy(reply.job) !== busy(state.job) || busy(reply.index) !== busy(state.index) ||
                JSON.stringify(reply.modules) !== JSON.stringify(state.modules);
            state = reply;
            updateMeters();
            if (redraw) draw();
            else announce();
            if (state.index_due && !active()) {
                try {
                    const index = verify(await changeModule('', 'refresh-index', ''));
                    if (!visible || sequence !== loadSequence) return;
                    indexError = '';
                    const wasBusy = busy(state.index);
                    state.index = index;
                    if (busy(index) !== wasBusy) draw();
                } catch (error) {
                    if (!visible || sequence !== loadSequence) return;
                    indexError = error.message;
                }
                announce();
            }
        } catch (error) {
            if (!visible || sequence !== loadSequence) return;
            readError = error.message;
            announce();
        }
        if (visible && sequence === loadSequence)
            timer = setTimeout(() => { if (node.isConnected) refresh(); }, active() || busy(state.index) ? 1600 : 30000);
    }

    function submit(module, action, version) {
        if (active()) return;
        ++loadSequence;
        clearTimeout(timer);
        lastError = '';
        pending = true;
        draw();
        return changeModule(module, action, version || '').then(verify).then(function(job) {
            state.job = job;
        }).catch(function(error) {
            lastError = error.message;
        }).finally(function() {
            pending = false;
            draw();
            if (visible) refresh();
        });
    }

    function explainRemoval(label, reason) {
        const controls = [button(_('Закрыть'), ui.hideModal)];
        if (options.openMethods) controls.push(button(_('К прокси'), () => {
            ui.hideModal();
            options.openMethods();
        }));
        ui.showModal(label, [E('p', {}, reason), E('div', {class: 'right'}, controls)]);
    }

    function confirmRemove(id, label) {
        ui.showModal(_('Удалить %s?').format(label), [
            E('p', {}, _('Настройки профилей и общие пакеты OpenWrt сохранятся.')),
            E('div', {class: 'right'}, [
                button(_('Отмена'), ui.hideModal), ' ',
                button(actions.remove, () => { ui.hideModal(); submit(id, 'remove', ''); })
            ])
        ]);
    }

    node.refresh = function() { visible = true; return refresh(); };
    node.pause = function() { visible = false; ++loadSequence; clearTimeout(timer); };
    updateMeters();
    draw();
    return node;
}

return baseclass.extend({
    load() { return readModules().then(verify).catch(error => ({modules: [], error: error.message})); },
    render
});
