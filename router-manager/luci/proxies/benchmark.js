'use strict';
'require baseclass';
'require rpc';
'require ui';

const preview = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'benchmark_preview', params: ['request']});
const submit = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'benchmark_submit', params: ['request']});
const status = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'benchmark_status', params: ['job']});
const cancel = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'benchmark_cancel', params: ['job']});
const current = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'benchmark_current'});
const lookup = rpc.declare({nobatch: true, object: 'luci.kedrtm', method: 'benchmark_lookup', params: ['token']});

const labels = {
    direct: _('Напрямую'),
    hostfakesplit: _('Hostfake'),
    multisplit: _('Разделение в двух точках'),
    'split-start': _('Разделение в начале'),
    'split-sni': _('Разделение в имени сайта'),
    multidisorder: _('Перестановка частей'),
    'zapret2-standard': _('Стандартный Zapret 2'),
    'split-two': _('Разделение после второго байта'),
    'split-ext': _('Разделение в расширении TLS'),
    'split-ext-late': _('Разделение внутри расширения TLS'),
    'split-host': _('Разделение у начала имени'),
    'split-wide': _('Разделение в трёх точках'),
    'split-dense': _('Разделение на мелкие части'),
    'disorder-start': _('Перестановка в начале'),
    'disorder-name': _('Перестановка в имени сайта'),
    'disorder-ext': _('Перестановка в расширении TLS'),
    'disorder-host': _('Перестановка у начала имени'),
    'disorder-wide': _('Перестановка в трёх точках'),
    'disorder-dense': _('Перестановка мелких частей'),
    'tcpseg-start': _('TCP-сегмент в начале'),
    'tcpseg-name': _('TCP-сегмент в имени сайта')
};
const errors = {
    insufficient_memory: _('Для проверки нужно 64 МБ свободной памяти.'),
    foreign_queues: _('Другая служба обрабатывает тестовый трафик.'),
    no_private_queue: _('Тестовые очереди заняты.'),
    invalid_method: _('Метод Zapret больше не доступен.'),
    cancelled_or_state_changed: _('Проверка остановлена. Если правила изменились, запустите её заново.'),
    worker_exited: _('Проверка прервалась.'),
    benchmark_failed: _('Проверку завершить не удалось.'),
    benchmark_time_budget: _('Истекло время проверки.'),
    verified_response: _('Адрес доступен'),
    http_status: _('Ответ HTTP'),
    independent_dns_failed: _('DNS не вернул адрес'),
    rule_membership_unknown: _('Принадлежность правилу не подтверждена'),
    actual_socket_outside_catalog: _('Адрес не подходит под условия правила'),
    connect_timeout: _('Таймаут подключения'),
    connect_failed: _('Ошибка подключения'),
    tls_timeout: _('Таймаут TLS'),
    tls_certificate: _('Ошибка сертификата'),
    tls_failed: _('Ошибка TLS'),
    http_timeout: _('Таймаут HTTP'),
    http_failed: _('Ошибка HTTP'),
    source_failed: _('Маршрут к адресу недоступен')
};
const fakeLabels = {
    md5: 'TCP MD5',
    checksum: _('контрольная сумма'),
    sequence: _('номера TCP'),
    timestamp: _('метка времени TCP'),
    ttl: 'TTL'
};
const splitLabels = {
    split: _('Разделение'),
    'split-sni': _('Разделение SNI'),
    'split-overlap': _('Разделение с перекрытием'),
    disorder: _('Перестановка'),
    'disorder-sni': _('Перестановка SNI'),
    'disorder-overlap': _('Перестановка с перекрытием'),
    fakedsplit: _('Разделение с подменой'),
    fakeddisorder: _('Перестановка с подменой'),
    hostfake: 'Hostfake',
    'hostfake-disorder': _('Hostfake с перестановкой')
};

function label(id) {
    const match = /^fake-([a-z]+)-(.+)$/.exec(id);
    if (match && fakeLabels[match[1]] && splitLabels[match[2]]) {
        return _('%s + Fake (%s)').format(splitLabels[match[2]], fakeLabels[match[1]]);
    }
    return labels[id] || id;
}

async function checked(call) {
    const reply = await call;
    if (!reply || reply.error) throw new Error(reply?.error || _('Нет ответа от KedrTM.'));
    return reply;
}

function button(text, click, attrs = {}) {
    return E('button', {class: 'btn', type: 'button', click, ...attrs}, text);
}

function open({method, ruleName, catalogs, strategy, mixed, applyLabel, onSelect}) {
    const [catalog, ...related_catalogs] = catalogs;
    const baseline = E('p', {class: 'kedrtm-benchmark-current'}, strategy
        ? _('Выбрано для правила: %s').format(label(strategy))
        : mixed ? _('В источниках этого правила выбраны разные пресеты.')
            : _('По умолчанию: %s').format(label(method.strategy || 'hostfakesplit')));
    const count = E('input', {type: 'number', min: 1, step: 1, required: true,
        inputmode: 'numeric', 'data-benchmark': 'count'});
    const limit = E('span', {class: 'kedrtm-benchmark-limit'});
    const message = E('p', {role: 'status', 'data-benchmark': 'status', class: 'kedrtm-benchmark-status'});
    const progress = E('progress', {max: 1, value: 0, 'aria-label': _('Ход проверки')});
    const output = E('div');
    let maximum = 0, inFlight = true, job = null, other = false, timer, requestToRetry;
    let pollVersion = 0, stopping = false, pendingChoice = null, rendered = '';

    function request(addresses) {
        return {method: method.id, catalog, related_catalogs, count: addresses, timeout: 4, repeats: 1};
    }

    function controls() {
        const running = !!job?.worker_active;
        count.disabled = inFlight || stopping || other || running || !maximum;
        start.disabled = count.disabled || !count.validity.valid || !!job?.cleanup_required;
        stop.hidden = other || !(running || job?.cleanup_required);
        stop.disabled = inFlight || stopping;
        progress.hidden = other || !running;
        for (const choice of output.querySelectorAll('[data-benchmark-strategy]')) {
            choice.disabled = inFlight || stopping || !!job?.cleanup_required;
        }
    }

    function close() {
        clearTimeout(timer);
        pollVersion++;
        ui.hideModal();
    }

    function choose({preset, revision}) {
        if (onSelect(preset, revision)) {
            close();
            return true;
        }
        message.textContent = _('Правило изменилось. Запустите проверку заново.');
        return false;
    }

    function details(result, row) {
        const list = [...(row.samples || []), ...(result.resolution || [])];
        if (!list.length) return '';
        return E('details', {class: 'kedrtm-benchmark-details'}, [
            E('summary', {}, _('Адреса и ответы')),
            E('ul', {}, list.map(item => E('li', {}, [
                E('span', {}, item.host), E('span', {}, (errors[item.reason] || _('Ответ получен')) +
                    (item.http_status ? ' · ' + item.http_status : ''))
            ])))
        ]);
    }

    function showResults(result, revision, running) {
        if (result.measurement_version !== 2) {
            output.replaceChildren(E('p', {class: 'kedrtm-benchmark-summary'},
                _('Запустите проверку заново. Предыдущий замер не подтверждал обработку пакетов.')));
            return;
        }
        const rows = [...result.results].sort((a, b) => b.successes - a.successes
            || Number(b.valid_measurement) - Number(a.valid_measurement));
        const successful = rows.filter(row => row.strategy !== 'direct' && row.valid_measurement && row.successes > 0);
        const best = successful[0];
        const direct = rows.find(row => row.strategy === 'direct');
        const tied = best ? successful.filter(row => row.successes === best.successes).length : 0;
        const summary = result.partial
            ? best ? _('Лучший результат среди проверенных стратегий: %s').format(best.successes + '/' + best.total)
                : _('Среди проверенных стратегий пока нет подтверждённых успешных ответов.')
            : !rows.some(row => row.strategy !== 'direct' && row.valid_measurement)
            ? _('Zapret не отправил изменённые пакеты. Результаты стратегий не подтверждены.')
            : best && best.successes > (direct?.successes || 0)
            ? tied > 1 ? _('Несколько пресетов показали лучший результат: %s.').format(best.successes + '/' + best.total)
                : _('Лучший результат среди пресетов: %s').format(label(best.strategy))
            : direct?.successes > 0 ? _('Прямое подключение прошло не меньше проверок, чем пресеты.')
                : _('Ни один вариант не подтвердил доступ к выбранным адресам.');
        const previous = output.querySelector('ol');
        const expanded = new Map(Array.from(previous?.children || [], item =>
            [item.dataset.benchmarkResult, Array.from(item.querySelectorAll('details'), detail => detail.open)]));
        const results = E('ol', {class: 'kedrtm-benchmark-results'}, rows.map(row => {
            const available = row.strategy !== 'direct' && row.valid_measurement && row.successes > 0;
            const active = row.strategy === strategy;
            const text = running ? _('Остановить и выбрать') : _('Выбрать');
            const choice = available && !active ? button(text, () => {
                if (inFlight || stopping || job.cleanup_required) return;
                const selection = {preset: row.strategy, revision};
                if (job.worker_active) stopTests(selection);
                else choose(selection);
            }, {'data-benchmark-strategy': row.strategy, 'aria-label': text + ' · ' + label(row.strategy)}) : '';
            const percent = row.total ? Math.floor(100 * row.successes / row.total) : 0;
            const item = E('li', {class: 'kedrtm-benchmark-result', 'data-benchmark-result': row.strategy}, [
                E('div', {class: 'kedrtm-benchmark-result-main'}, [
                    E('div', {}, [E('strong', {}, label(row.strategy)),
                        active ? E('small', {}, _('Выбрано для правила')) : '',
                        row.strategy === 'direct' ? '' : E('small', {}, row.valid_measurement
                            ? _('Изменённых пакетов отправлено: %s').format(row.generated_packets)
                            : _('Обработка не подтверждена'))]),
                    E('div', {class: 'kedrtm-benchmark-rating',
                        'data-high-score': String(available && percent >= 80)}, [
                        E('span', {class: 'kedrtm-benchmark-score'}, row.valid_measurement
                            ? row.successes + '/' + row.total : '—/' + row.total),
                        row.valid_measurement ? E('small', {}, percent + '%') : ''
                    ]),
                    choice
                ]),
                row.tls_actions?.length ? E('details', {class: 'kedrtm-benchmark-details'}, [
                    E('summary', {}, _('Параметры TLS')),
                    E('code', {class: 'kedrtm-benchmark-parameters'}, row.tls_actions.join('\n'))
                ]) : '',
                details(result, row)
            ]);
            const state = expanded.get(row.strategy);
            if (state) item.querySelectorAll('details').forEach((detail, index) => { detail.open = state[index]; });
            return item;
        }));
        const scroll = previous?.scrollTop || 0;
        output.replaceChildren(E('p', {class: 'kedrtm-benchmark-summary'}, summary), results,
            result.unresolved ? E('p', {class: 'kedrtm-benchmark-limit'},
                _('DNS не вернул адрес для %s целей.').format(result.unresolved)) : '',
            best ? E('p', {class: 'kedrtm-benchmark-limit'}, _('После выбора нажмите «%s» в распределении.').format(applyLabel)) : '');
        results.scrollTop = scroll;
    }

    function report(value) {
        clearTimeout(timer);
        job = value;
        const running = !!job.worker_active;
        const selection = pendingChoice;
        if (!running) {
            stopping = false;
            pendingChoice = null;
        }
        const phases = {queued: _('Ожидание запуска…'), preparing: _('Получаем адреса…'), testing: _('Проверяем пресеты…'),
            complete: _('Проверка завершена'), cancelled: _('Проверка остановлена'), error: _('Ошибка проверки'),
            interrupted: _('Проверка прервалась'), launch_failed: _('Запуск проверки не удался')};
        const tested = Number(value.tested || 0);
        const counts = value.total ? '%s/%s'.format(tested, value.total) : '';
        const position = value.strategies_total ? '%s/%s'.format(Number(value.completed || 0) + 1, value.strategies_total) : '';
        const detail = value.strategy ? [position, label(value.strategy), counts].filter(Boolean).join(' · ') : counts;
        message.textContent = errors[value.reason] || [phases[value.phase], detail].filter(Boolean).join(' ');
        if (stopping) message.textContent = _('Останавливаем проверку…');
        if (value.cleanup_required && !running) message.textContent += ' ' + _('Нажмите «Остановить».');
        if (value.strategy) {
            const number = value.total || 1;
            progress.max = Number(value.strategies_total || 1) * number;
            progress.value = Number(value.completed || 0) * number + tested;
        } else {
            progress.max = Number(value.total || 1);
            progress.value = tested;
        }
        if (value.result) {
            const key = [value.job, value.revision, value.result.results?.length, value.result.partial, running].join('/');
            if (key !== rendered) {
                showResults(value.result, value.revision, running);
                rendered = key;
            }
        }
        if (selection && !running && !value.cleanup_required && choose(selection)) return;
        controls();
        if (running) timer = setTimeout(poll, 800);
    }

    async function poll() {
        if (!root.isConnected) return;
        const version = ++pollVersion;
        try {
            const next = await checked(status(job.job));
            if (version === pollVersion && root.isConnected) report(next);
        } catch (error) {
            if (version !== pollVersion || !root.isConnected) return;
            message.textContent = error.message;
            timer = setTimeout(poll, 1800);
        }
    }

    async function run() {
        if (start.disabled) return;
        inFlight = true;
        rendered = '';
        output.replaceChildren();
        message.textContent = _('Запускаем проверку…');
        controls();
        try {
            if (!requestToRetry) {
                const selected = request(Number(count.value));
                const plan = await checked(preview(JSON.stringify(selected)));
                const token = Array.from(crypto.getRandomValues(new Uint8Array(16)),
                    byte => byte.toString(16).padStart(2, '0')).join('');
                requestToRetry = {...selected, revision: plan.revision, rule_revision: plan.rule_revision, token};
            }
            const started = await checked(submit(JSON.stringify(requestToRetry)));
            requestToRetry = null;
            job = {...started, worker_active: true};
            await poll();
        } catch (error) {
            message.textContent = error.message;
            if (requestToRetry) {
                try {
                    const resumed = await checked(lookup(requestToRetry.token));
                    if (resumed.found) report(resumed);
                    requestToRetry = null;
                } catch (_) {}
            }
        } finally {
            inFlight = false;
            controls();
        }
    }

    async function stopTests(selection = null) {
        if (inFlight || stopping) return;
        clearTimeout(timer);
        pollVersion++;
        stopping = true;
        pendingChoice = selection;
        message.textContent = _('Останавливаем проверку…');
        controls();
        try {
            const next = await checked(cancel(job.job));
            if (root.isConnected) report(next);
        } catch (error) {
            if (!root.isConnected) return;
            stopping = false;
            pendingChoice = null;
            message.textContent = error.message;
            controls();
            if (job.worker_active) timer = setTimeout(poll, 800);
        }
    }

    const start = button(_('Проверить'), run, {class: 'btn cbi-button-action', 'data-benchmark': 'start'});
    const stop = button(_('Остановить'), () => stopTests(), {'data-benchmark': 'cancel'});
    const root = E('section', {class: 'kedrtm-benchmark', 'data-rule-benchmark': catalog}, [
        baseline,
        E('div', {class: 'kedrtm-benchmark-setup'}, [
            E('label', {}, [E('span', {}, _('Адресов для проверки')), E('span', {class: 'kedrtm-benchmark-count'}, [count, limit])]),
            start, stop
        ]),
        progress, message, output,
        E('div', {class: 'kedrtm-form-actions'}, [
            strategy || mixed ? button(_('Вернуть общий пресет'), () => { if (onSelect(null)) close(); }) : '',
            button(_('Закрыть'), close, {'data-kedrtm-dismiss': 'true', 'data-benchmark': 'close'})
        ])
    ]);
    count.addEventListener('input', () => { requestToRetry = null; controls(); });
    ui.showModal(_('Подбор стратегии') + ' · ' + ruleName, [root]);
    controls();
    message.textContent = _('Получаем адреса правила…');
    Promise.all([checked(preview(JSON.stringify(request(1)))), checked(current())]).then(([value, existing]) => {
        if (!root.isConnected) return;
        maximum = value.plan.total_targets;
        count.max = maximum;
        const sameRule = existing.found && existing.method === method.id && existing.catalog === catalog &&
            JSON.stringify(existing.related_catalogs || []) === JSON.stringify(related_catalogs);
        const previous = sameRule && (existing.result?.plan?.target_count || existing.total);
        count.value = maximum ? Math.min(maximum, previous || 8) : '';
        limit.textContent = maximum ? _('из %s').format(maximum) : '';
        if (sameRule) report(existing);
        else if (existing.worker_active || existing.cleanup_required) {
            other = true;
            message.textContent = _('В другом правиле уже идёт проверка. Закройте окно и откройте его позже.');
        } else message.textContent = maximum ? _('Пресетов Zapret: %s. Сравнение с прямым подключением по HTTP и HTTPS.')
            .format(value.plan.strategies.length - 1)
            : _('В правиле нет конкретных адресов для проверки.');
    }).catch(error => { message.textContent = error.message; })
        .finally(() => { inFlight = false; controls(); });
}

return baseclass.extend({open, label});
