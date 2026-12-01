'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.operation_v2 as operation';

const readModules = rpc.declare({object: 'luci.kedrtm', method: 'modules_read', nobatch: true});
const changeModule = rpc.declare({object: 'luci.kedrtm', method: 'module_action',
    params: ['module', 'action', 'version'], nobatch: true});

const labels = {
    'vpn': [_('VPN-сервер'), _('VLESS + REALITY + XHTTP, пользователи и подписки')],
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
        E('div', {class: 'kedrtm-modules-storage'}, [diskMeter.node, ramMeter.node]), feedback, cards
    ]);
    let state = initial, pending = false, visible = false, timer,
        readError = initial.error || '', indexError = '', loadSequence = 0, progress;

    function endProgress() { progress?.end(); progress = null; }

    function finishProgress(error) {
        const handle = progress;
        progress = null;
        if (!handle) return;
        if (error) handle.choose(error, [_('Закрыть')]).finally(() => handle.end());
        else handle.finish(_('Операция с модулем завершена.'));
    }

    function jobError(job) {
        if (job?.phase === 'interrupted') return _('Операция прервана');
        if (job?.phase !== 'failed') return '';
        return job.error === 'APK package database is busy. Try again when the other operation finishes.'
            ? _('База пакетов APK занята. Повторите операцию, когда она освободится.')
            : job.error || _('Ошибка операции');
    }

    function active() {
        return pending || busy(state.job);
    }

    function announce() {
        const indexFailed = ['failed', 'interrupted'].includes(state.index?.phase);
        const error = readError || (indexFailed ? _('Ошибка обновления репозиториев') : indexError);
        feedback.classList.toggle('error', Boolean(error));
        if (feedback.textContent !== error) feedback.textContent = error;
        feedback.title = indexFailed && !readError ? state.index.error || error : error;
    }

    function draw() {
        announce();
        cards.replaceChildren(...state.modules.map(function(row) {
            const [label, summary] = labels[row.id] || [row.id, ''];
            const current = row.installed;
            const candidate = row.available;
            const releaseUpgrade = row.release_upgrade;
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
            const updateBlock = row.in_use ? (row.id === 'vpn'
                ? _('Остановите VPN-сервер.')
                : _('Остановите методы и примените маршрутизацию.')) : '';
            const removeBlock = updateBlock || (row.configured ? _('Остановите методы модуля.') : '');
            const controls = [];
            if (!current) {
                controls.push(button(actions.install, () => submit(row.id, 'install', candidate?.version),
                    active() || !candidate, candidate ? '' : _('Пакет отсутствует в подключённых репозиториях APK.')));
            } else {
                if (row.upgrade) controls.push(button(actions.update,
                    () => submit(row.id, 'update', candidate.version), active() || !!updateBlock, updateBlock));
                controls.push(button(actions.remove, () => {
                    if (removeBlock) explainRemoval(label, removeBlock, row.id);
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
            const upgradeClass = row.upgrade || releaseUpgrade ? ' kedrtm-module-has-update' : '';
            return E('article', {class: 'cbi-section kedrtm-module-card' + upgradeClass, 'data-module': row.id}, [
                E('div', {class: 'kedrtm-module-title'}, [
                    E('h3', {}, label), status
                ]),
                summary ? E('p', {class: 'kedrtm-module-summary'}, summary) : '',
                row.id === 'compat' ? E('ul', {class: 'kedrtm-module-protocols'},
                    extraProtocols.map(protocol => E('li', {}, protocol))) : '',
                E('dl', {class: 'kedrtm-module-size'}, details.flatMap(([term, value]) =>
                    [E('dt', {}, term), E('dd', {}, value)])),
                row.upgrade ? E('p', {class: 'kedrtm-module-update'}, _('Доступна версия %s').format(candidate.version)) : '',
                releaseUpgrade ? E('p', {class: 'kedrtm-module-update'},
                    E('a', {href: releaseUpgrade.url}, _('Версия %s в GitHub Releases').format(releaseUpgrade.version))) : '',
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
            if (!busy(state.job)) finishProgress(jobError(state.job));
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
            if (progress) finishProgress(error.message);
            else readError = error.message;
            announce();
        }
        if (visible && sequence === loadSequence)
            timer = setTimeout(() => { if (node.isConnected) refresh(); }, active() || busy(state.index) ? 1600 : 30000);
    }

    function submit(module, action, version) {
        if (active()) return;
        ++loadSequence;
        clearTimeout(timer);
        pending = true;
        const title = {install: _('Установка модуля'), update: _('Обновление модуля'), remove: _('Удаление модуля')}[action];
        progress = operation.begin(title, (labels[module] || [module])[0]);
        draw();
        return changeModule(module, action, version || '').then(verify).then(function(job) {
            state.job = job;
            if (!busy(job)) finishProgress(jobError(job));
        }).catch(function(error) {
            finishProgress(error.message);
        }).finally(function() {
            pending = false;
            draw();
            if (visible) refresh();
        });
    }

    function explainRemoval(label, reason, id) {
        const controls = [button(_('Закрыть'), ui.hideModal)];
        const open = id === 'vpn' ? options.openVpn : options.openMethods;
        if (open) controls.push(button(id === 'vpn' ? _('К VPN-серверу') : _('К прокси'), () => {
            ui.hideModal();
            open();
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
    node.pause = function() { visible = false; ++loadSequence; clearTimeout(timer); endProgress(); };
    updateMeters();
    draw();
    return node;
}

return baseclass.extend({
    load() { return readModules().then(verify).catch(error => ({modules: [], error: error.message})); },
    render
});
