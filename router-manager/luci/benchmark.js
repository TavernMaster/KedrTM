'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.catalog_display_v1 as display';

const inventory = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'routing_read' });
const readMethods = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'read' });
const preview = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'benchmark_preview', params: ['request'] });
const submit = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'benchmark_submit', params: ['request'] });
const status = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'benchmark_status', params: ['job'] });
const cancel = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'benchmark_cancel', params: ['job'] });
const current = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'benchmark_current' });
const lookup = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'benchmark_lookup', params: ['token'] });
const save = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_save', params: ['id', 'settings', 'revision'] });
const action = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'method_action', params: ['id', 'action', 'revision'] });

function checked(value) {
    if (!value || value.error) throw new Error(value && value.error || _('Операция не выполнена.'));
    return value;
}
function bounded(request) {
    let timer;
    return Promise.race([request, new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new Error(_('Время ожидания истекло. Статус можно проверить повторно.'))), 20000);
    })]).finally(() => clearTimeout(timer));
}
function field(label, input, hint) {
    return E('label', { class: 'kedrtm-field' }, [E('span', {}, label), input, hint ? E('small', {}, hint) : '']);
}
const issueLabels = {
    cidr_requires_explicit_service_host: _('Для подсетей нужен конкретный адрес сервиса.'),
    regex_membership_requires_native_adapter: _('Соответствие регулярным выражениям пока не проверяется.'),
    keyword_requires_concrete_hostname: _('Для ключевых слов укажите полное имя сайта.'),
    leading_dot_suffix_requires_concrete_subdomain: _('Укажите существующий поддомен.'),
    udp_application_not_measured_by_http_tls: _('Голос и другой UDP этим HTTP/TLS-тестом не оцениваются.'),
    source_predicate_checked_against_actual_router_socket: _('Условия по источнику проверяются для реального соединения роутера.'),
    proposed_target_does_not_match_full_predicate: _('Некоторые адреса исключены по условиям правила.'),
    target_membership_requires_runtime_verification: _('Соответствие части целей будет проверено после DNS и выбора источника.'),
    target_sampling_limited: _('Проверяется ограниченная выборка адресов.'),
    nonpublic_ip_not_probed: _('Локальные IP-адреса пропущены.'),
    unusable_hostname: _('Некоторые имена не подходят для HTTP/TLS-проверки.')
};
const reasonLabels = {
    insufficient_memory: _('Недостаточно свободной памяти для теста: требуется не менее 64 МБ.'),
    foreign_queues: _('Другие обработчики пакетов мешают подтвердить путь DIRECT.'),
    no_private_queue: _('Все тестовые очереди заняты.'), invalid_method: _('Выберите собственный метод zapret.'),
    cancelled_or_state_changed: _('Тест отменён либо настройки изменились.'), worker_exited: _('Исполнитель теста завершился.'),
    benchmark_failed: _('Тест завершился с ошибкой.'), benchmark_time_budget: _('Истёк общий лимит времени.'),
    verified_response: _('Ответ подтверждён'),
    http_status: _('Ответ HTTP'), independent_dns_failed: _('Не удалось получить адрес через независимый DNS'),
    catalog_membership_unknown: _('Соответствие правилу не подтверждено'),
    actual_socket_outside_catalog: _('Соединение роутера не соответствует условиям правила'),
    connect_timeout: _('Таймаут TCP'), connect_failed: _('Не удалось подключиться по TCP'),
    tls_timeout: _('Таймаут TLS'), tls_certificate: _('Ошибка сертификата TLS'), tls_failed: _('Ошибка TLS'),
    http_timeout: _('Таймаут HTTP'), http_failed: _('Некорректный ответ HTTP'), source_failed: _('Не удалось выбрать исходящий адрес')
};

return baseclass.extend({
    open: function(options) {
        const method = options.method;
        const catalog = E('select', { 'data-benchmark': 'catalog' });
        const manual = E('textarea', { rows: 3, 'data-benchmark': 'manual', placeholder: 'example.com\nhttps://example.net:8443' });
        const timeout = E('input', { type: 'number', min: 2, max: 8, value: 5, 'data-benchmark': 'timeout' });
        const repeats = E('input', { type: 'number', min: 1, max: 2, value: 1, 'data-benchmark': 'repeats' });
        const budget = E('input', { type: 'number', min: 30, max: 180, value: 120, 'data-benchmark': 'budget' });
        const message = E('p', { role: 'status', 'data-benchmark': 'status' });
        const planView = E('div'), resultView = E('div');
        let proof = null, job = null, timer = null, closed = false, writing = false, active = false, sequence = 0;
        let chosen = null, resultRevision = null, pendingRequest = null;
        function request() {
            return { method: method.id, catalog: catalog.value,
                manual: manual.value.split(/\r?\n/).map(value => value.trim()).filter(Boolean),
                timeout: Number(timeout.value), repeats: Number(repeats.value), budget: Number(budget.value) };
        }
        function controls() {
            [catalog, manual, timeout, repeats, budget, checkButton].forEach(input => { input.disabled = writing || active; });
            startButton.disabled = writing || active || !proof || !proof.plan.targets.length;
            cancelButton.disabled = writing || !job || !(active || job.cleanup_required);
        }
        function changed() { sequence++; proof = null; chosen = null; pendingRequest = null; planView.replaceChildren(); resultView.replaceChildren(); controls(); }
        function close() {
            closed = true;
            if (timer) clearTimeout(timer);
            if (options.container) {
                root.remove();
                options.onClose?.();
            } else ui.hideModal();
        }
        async function saveStrategy(restart) {
            if (writing || active || !chosen || !resultRevision) return;
            writing = true; controls();
            closeButton.disabled = true;
            resultView.querySelectorAll('button,input').forEach(input => { input.disabled = true; });
            const strategy = chosen;
            let saved = null;
            try {
                const fresh = checked(await bounded(readMethods()));
                if (fresh.revision !== resultRevision) throw new Error(_('Настройки изменились. Запустите сравнение заново.'));
                const item = fresh.methods.find(item => item.id === method.id && item.kind === 'zapret' && item.managed);
                if (!item) throw new Error(_('Метод больше не доступен.'));
                const settings = { kind: 'zapret', label: item.label, autostart: !!item.autostart, strategy };
                if (item.dns) settings.dns = item.dns;
                saved = checked(await bounded(save(item.id, JSON.stringify(settings), fresh.revision)));
                if (restart) {
                    checked(await bounded(action(item.id, fresh.runtime && fresh.runtime[item.id] && fresh.runtime[item.id].running ? 'restart' : 'start', saved.revision)));
                    if (options.onAction) options.onAction(item.id);
                    message.textContent = _('Стратегия сохранена. Перезапуск выбранного метода поставлен в очередь.');
                } else message.textContent = _('Стратегия сохранена. Для её запуска перезапустите выбранный метод.');
                if (options.onSaved) options.onSaved(saved, strategy);
                resultRevision = null;
            } catch (error) {
                message.textContent = (saved ? _('Настройки сохранены; запуск не подтверждён. ') : '') + String(error.message || error);
                if (saved && options.onSaved) options.onSaved(saved, strategy);
                if (saved && options.onAction) options.onAction(method.id);
            }
            finally { writing = false; closeButton.disabled = false; controls(); }
        }
        function renderResults(value) {
            resultView.replaceChildren(); chosen = null;
            const result = value.result;
            if (!result) return;
            resultRevision = value.revision;
            const summary = result.tie ? _('Ничья: несколько вариантов ответили одинаково.') :
                result.winner ? _('Лучший результат в этом запуске: ') + result.winner : _('Данных для выбора стратегии недостаточно.');
            resultView.appendChild(E('p', { class: 'kedrtm-benchmark-summary' }, summary));
            const body = E('tbody'), table = E('table', { class: 'table kedrtm-benchmark-results' }, [
                E('thead', {}, E('tr', {}, [_('Вариант'), _('Ответы'), _('Пакеты'), _('Выбрать')].map(label => E('th', {}, label)))), body]);
            for (const row of result.results) {
                const allowed = row.strategy !== 'direct' && row.valid_measurement && row.successes > 0 && value.method === method.id;
                const radio = E('input', { type: 'radio', name: 'kedrtm-benchmark-strategy', disabled: !allowed,
                    'data-benchmark-strategy': row.strategy, change: function() { chosen = row.strategy; updateSave(); } });
                // LuCI's attribute builder can retain a boolean attribute
                // even for false. Set the actual input property explicitly.
                radio.disabled = !allowed;
                const detail = E('details', {}, [E('summary', {}, row.strategy === 'direct' ? 'DIRECT' : row.strategy),
                    E('ul', {}, row.samples.map(sample => E('li', {}, sample.host + ':' + sample.port + ' · ' +
                        (reasonLabels[sample.reason] || _('Проверка не завершена')) +
                        (sample.http_status ? ' ' + sample.http_status : '') + ' · ' + sample.duration_ms + ' ms')))]);
                body.appendChild(E('tr', {}, [E('td', {}, detail), E('td', {}, row.valid_measurement ?
                    row.successes + ' / ' + row.samples.length : _('Обработка не подтверждена')),
                    E('td', {}, row.strategy === 'direct' ? '—' : String(row.queue_packets)), E('td', {}, radio)]));
            }
            resultView.appendChild(table);
            for (const item of result.resolution || []) resultView.appendChild(E('p', {}, item.host + ': ' +
                (reasonLabels[item.reason] || _('Ошибка DNS'))));
            const saveOnly = E('button', { type: 'button', class: 'btn', 'data-benchmark': 'save',
                click: () => saveStrategy(false) }, _('Сохранить стратегию'));
            const restart = E('button', { type: 'button', class: 'btn cbi-button-action', 'data-benchmark': 'restart',
                click: () => saveStrategy(true) }, options.running ? _('Сохранить и перезапустить метод') : _('Сохранить и запустить метод'));
            function updateSave() { saveOnly.disabled = restart.disabled = !chosen || !resultRevision; }
            updateSave();
            resultView.appendChild(E('p', { class: 'kedrtm-form-note' },
                _('HTTP/TLS-проверка не подтверждает работу голоса или всего приложения. Перезапуск может переподключить трафик выбранного метода.')));
            resultView.appendChild(E('div', { class: 'kedrtm-actions' }, [saveOnly, restart]));
        }
        function showStatus(value) {
            if (timer) clearTimeout(timer);
            timer = null;
            job = value; active = !!value.worker_active;
            const phases = { queued: _('В очереди'), preparing: _('Подготовка целей'), testing: _('Проверка'),
                complete: _('Сравнение завершено'), cancelled: _('Тест отменён'), error: _('Ошибка теста'),
                interrupted: _('Тест прерван'), launch_failed: _('Не удалось запустить тест') };
            message.textContent = (phases[value.phase] || _('Состояние неизвестно')) + (value.strategy ? ' · ' + value.strategy : '') +
                (value.reason ? ' · ' + (reasonLabels[value.reason] || _('Проверьте параметры теста.')) : '');
            if (value.cleanup_required) message.textContent += ' ' + _('Нажмите «Остановить / убрать остатки».');
            if (value.result) renderResults(value);
            controls();
            if (active && !closed) timer = setTimeout(poll, 1000);
        }
        async function poll() {
            timer = null; if (closed || !job) return;
            try { showStatus(checked(await bounded(status(job.job)))); }
            catch (error) {
                message.textContent = String(error.message || error);
                if (!closed) timer = setTimeout(poll, 3000);
            }
        }
        const checkButton = E('button', { type: 'button', class: 'btn', 'data-benchmark': 'preview', click: async function() {
            if (writing || active) return;
            const turn = ++sequence; writing = true; proof = null; resultView.replaceChildren(); controls();
            try {
                const prepared = checked(await bounded(preview(JSON.stringify(request()))));
                if (closed || turn !== sequence) return;
                proof = prepared;
                planView.replaceChildren(E('p', {}, _('Будут проверены: ') +
                    (proof.plan.targets.map(item => item.host + ':' + item.port).join(', ') || _('нет подходящих HTTP/TLS-целей'))),
                    E('ul', {}, proof.plan.issues.map(code => E('li', {}, issueLabels[code] || _('Покрытие правила неполное.')))));
                message.textContent = _('План готов. Предел времени: ') + proof.plan.budget + ' s.';
            } catch (error) { message.textContent = String(error.message || error); }
            finally { writing = false; controls(); }
        } }, _('Проверить цели'));
        const startButton = E('button', { type: 'button', class: 'btn cbi-button-action', 'data-benchmark': 'start', click: async function() {
            if (!proof || writing || active) return;
            writing = true; controls();
            if (!pendingRequest) {
                const token = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
                pendingRequest = { ...request(), revision: proof.revision, rule_revision: proof.rule_revision, token };
            }
            try {
                const launched = checked(await bounded(submit(JSON.stringify(pendingRequest))));
                job = launched; active = true; proof = null; pendingRequest = null; await poll();
            } catch (error) {
                message.textContent = String(error.message || error);
                try {
                    const resumed = checked(await bounded(lookup(pendingRequest.token)));
                    if (resumed.found) { pendingRequest = null; proof = null; showStatus(resumed); }
                } catch (_) {}
            }
            finally { writing = false; controls(); }
        } }, _('Запустить сравнение'));
        const cancelButton = E('button', { type: 'button', class: 'btn', 'data-benchmark': 'cancel', click: async function() {
            if (!job || writing) return;
            writing = true; controls();
            try { showStatus(checked(await bounded(cancel(job.job)))); }
            catch (error) { message.textContent = String(error.message || error); }
            finally { writing = false; controls(); }
        } }, _('Остановить / убрать остатки'));
        const closeButton = E('button', { type: 'button', class: 'btn', 'data-benchmark': 'close', click: close },
            options.container ? _('К настройкам') : _('Закрыть'));
        const root = E('div', { class: 'kedrtm-benchmark' }, [
            options.container ? E('h5', {}, _('Сравнение стратегий zapret')) : '',
            E('p', {}, method.label || method.id),
            E('p', {}, _('Сравнение DIRECT и двух стратегий на конкретных HTTP/TLS-адресах. Результат относится к этому подключению и времени теста.')),
            field(_('Правило'), catalog), field(_('Дополнительные цели — по одной на строку'), manual,
                _('Имя сайта или HTTP(S)-адрес без пути, параметров и учётных данных. Максимум три цели в одном запуске.')),
            E('div', { class: 'kedrtm-form-grid' }, [field(_('Таймаут, с'), timeout), field(_('Повторов'), repeats), field(_('Предел времени, с'), budget)]),
            message, planView, E('div', { class: 'kedrtm-actions' }, [checkButton, startButton, cancelButton, closeButton]), resultView]);
        [catalog, manual, timeout, repeats, budget].forEach(input => {
            input.addEventListener('input', changed); input.addEventListener('change', changed);
        });
        if (options.container) {
            options.container.appendChild(root);
            closeButton.focus();
        } else ui.showModal(_('Сравнение стратегий zapret'), [root]);
        writing = true; controls();
        Promise.all([bounded(inventory()).then(checked), bounded(current()).then(checked)]).then(([data, existing]) => {
            if (closed) return;
            const categories = (data.categories || []).filter(item => !options.assignedOnly || item.tcp?.explicit || item.udp?.explicit);
            for (const group of display.group(categories)) {
                const multiple = group.sources.length > 1;
                const entries = group.sources.map(item => E('option', {value: item.id}, multiple ? display.source(item) : group.label));
                if (multiple) catalog.appendChild(E('optgroup', {label: group.label}, entries));
                else catalog.appendChild(entries[0]);
            }
            if (existing.found && (existing.method === method.id || existing.worker_active || existing.cleanup_required)) {
                if ([...catalog.options].some(item => item.value === existing.catalog)) catalog.value = existing.catalog;
                showStatus(existing);
            }
        }).catch(error => { if (!closed) message.textContent = String(error.message || error); })
            .finally(() => { writing = false; controls(); });
        return close;
    }
});
