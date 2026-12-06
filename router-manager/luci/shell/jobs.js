'use strict';
'require baseclass';
'require rpc';
'require routermanager.operation_v4 as operation';

const submit = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_submit', params: ['action','revision','arguments','apply','token'] });
const fetchCatalog = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'rule_fetch', params: ['id','revision','token'] });
const status = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_status', params: ['job'] });
const waitStatus = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_status', params: ['job','phase'] });
const lookup = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_lookup', params: ['token'] });
const recover = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_recover', params: ['job'] });
const safe = ['applied','saved','ready','unchanged','rolled_back','rejected','launch_failed'];
const successful = ['applied','saved','ready','unchanged'];
const retryWindow = 120000;

function busyReply(code) {
    return code === 'operation_busy' || code === 'Another KedrTM policy edit is running';
}

function overlapMessage(value) {
    const details = (value.overlaps || []).map(item => item.value + ' · ' + (item.label || item.catalog));
    return _('Адреса уже есть в других правилах.') + (details.length ? ' ' + details.join(', ') : '');
}

function policyChangedMessage() {
    return _('Настройки изменились в другой операции. Загрузите текущую версию перед повторным сохранением.');
}

function checked(value) {
    if (!value || typeof value!=='object' || Array.isArray(value) || value.error) {
        const error = new Error(['rule_overlap', 'catalog_overlap'].includes(value?.error) ? overlapMessage(value) :
            value===6?_('Недостаточно прав для этого действия.'):busyReply(value?.error)
            ? _('Сейчас выполняется другое действие. Дождитесь его завершения.')
            : value?.error === 'policy_changed'
            ? policyChangedMessage()
            : _('Не удалось выполнить запрос. Обновите настройки и повторите проверку.'));
        error.code=value===6?'permission_denied':value && value.error || 'invalid_reply'; throw error;
    }
    return value;
}
function timed(promise) {
    let timer;
    return Promise.race([promise,new Promise((resolve,reject)=>{timer=setTimeout(()=>reject(new Error(_('Время ожидания истекло.'))),15000);})])
        .finally(()=>clearTimeout(timer));
}
function token() {
    const bytes = new Uint8Array(16);
    if (window.crypto && crypto.getRandomValues) crypto.getRandomValues(bytes);
    else for (let i=0;i<bytes.length;i++) bytes[i]=Math.floor(Math.random()*256);
    return Array.from(bytes).map(value=>value.toString(16).padStart(2,'0')).join('');
}

return baseclass.extend({
    checked: checked,
    observer: function(callbacks = {}) {
        let pending = null, busy = false, failures = 0, request = null, timer = null, sequence = 0;
        let observations = 0, progress;
        const storage = 'kedrtm-policy-job';
        function showProgress(message) {
            const title = {apply: _('Применение маршрутизации'), rule_fetch: _('Загрузка правила'),
                method_stop: _('Остановка прокси'), method_remove: _('Удаление прокси'), dns: _('Сохранение настроек DNS'),
                subscription_refresh: _('Обновление подписки')}[request?.action];
            if (progress) progress.update(message);
            else progress = operation.begin(title || _('Сохранение изменений'), message,
                callbacks.inlineProgress?.(request?.action));
            return progress;
        }
        function setBusy(value) {
            if (busy === value) return;
            busy = value;
            if (callbacks.lock) callbacks.lock(value);
        }
        function remember() {
            try {
                if (!pending) sessionStorage.removeItem(storage);
                else {
                    const retryRequest = !pending.job && ['assign', 'apply', 'rule_unassign'].includes(request?.action) ? request : undefined;
                    sessionStorage.setItem(storage, JSON.stringify({...pending, request: retryRequest}));
                }
            } catch (_) {}
        }
        function showError(handle, message) {
            return handle.choose(message, [_('Закрыть')]).finally(() => handle.end());
        }
        function failed(error) {
            const message = String(error.message || error);
            const handle = showProgress(message);
            if (!pending) {
                progress = null;
                return showError(handle, message);
            }
            if (++failures <= 5) {
                timer = setTimeout(find, 2000);
                return;
            }
            return handle.choose(message, [_('Проверить состояние')]).then(() => { failures = 0; return find(); });
        }
        async function finish(value) {
            sequence++; if(timer)clearTimeout(timer);
            const messages = { applied:_('Настройки применены. Проверьте работу приложений.'),
                saved:_('Настройки сохранены. Маршрутизация ещё не применена.'),
                ready:_('Правило загружено.'), unchanged:_('Изменений нет.'),
                rolled_back:_('Изменение не применилось. Предыдущие настройки восстановлены.'),
                rejected:_('Действие отклонено. Обновите настройки и повторите проверку.'),
                launch_failed:_('Не удалось запустить действие.') };
            const message = ['rule_overlap', 'catalog_overlap'].includes(value.reason) ? overlapMessage(value) :
                value.reason === 'policy_changed' ? policyChangedMessage() :
                value.reason === 'operation_busy' ? _('Время ожидания истекло. Повторите сохранение, когда текущая операция завершится.') :
                value.action === 'subscription_refresh' && value.phase === 'rejected'
                    ? _('Не удалось обновить подписку. Сохранённый список серверов доступен.') :
                messages[value.phase];
            const handle = showProgress(message);
            pending=null; remember();
            try {
                const result = await callbacks.done?.(value, handle);
                const text = typeof result === 'string' ? result : message;
                if (successful.includes(value.phase)) handle.finish(text);
                else showError(handle, text);
            } catch (error) {
                showError(handle, String(error.message || error));
            } finally {
                progress=null; request=null; setBusy(false);
            }
        }
        async function restore() {
            const message = _('Действие прервалось. Требуется проверка и восстановление.');
            const handle = showProgress(message);
            await handle.choose(message, [_('Проверить и восстановить')]);
            const cancel = await handle.choose(_('KedrTM проверит текущее состояние и при необходимости вернёт прежние настройки. Интернет-соединения устройств могут переподключиться.'),
                [_('Восстановить'), _('Отмена')]);
            if (cancel) return find();
            handle.update(_('Восстанавливаем настройки…'));
            return timed(recover(pending.job)).then(checked).then(() => poll());
        }
        function poll(previous) {
            const mine=sequence;
            const check = previous ? waitStatus(pending.job, previous) : status(pending.job);
            return timed(check).then(checked).then(function(value) {
                if(mine!==sequence)return;
                failures=0;
                if(safe.includes(value.phase)) return finish(value);
                if(!value.running && ['interrupted','rollback_failed'].includes(value.phase)) return restore();
                const message = value.phase==='waiting'?_('Изменения приняты. Они применятся после текущей операции.'):
                        value.phase==='preparing'?(request?.action === 'subscription_refresh'
                            ? _('Загружаем список серверов…') : _('Готовим изменения правил…')):
                        value.phase==='applying'?_('Применяем маршрутизацию…'):
                        value.phase==='recovering'||value.phase==='rolling_back'?_('Проверяем и восстанавливаем настройки…'):_('Выполняем действие…');
                showProgress(message);
                const phase = value.wait_for_phase ? value.phase : undefined;
                timer=setTimeout(() => poll(phase), phase ? 0 : ++observations <= 5 ? 250 : 750);
            }).catch(function(error){
                if (mine !== sequence) return;
                return failed(error);
            });
        }
        function find() {
            if(!pending)return Promise.resolve();
            showProgress(_('Проверяем состояние операции…'));
            if(pending.job)return poll();
            const mine=sequence;
            return timed(lookup(pending.token)).then(checked).then(async function(value){
                if(mine!==sequence)return;
                if(value.found){pending.job=value.job;remember();return poll();}
                if (request && Date.now() < pending.retryUntil) return send();
                const message = _('Действие пока не найдено. Повторная отправка использует тот же идентификатор.');
                const choice = await progress.choose(message, [request ? _('Повторить отправку') : _('Обновить настройки'), _('Проверить состояние')]);
                if (choice) return find();
                if (request) return send();
                return finish({phase:'rejected'});
            }).catch(failed);
        }
        function send() {
            const mine = sequence;
            setBusy(true);
            const waiting = _('Ждём завершения текущей операции. Изменения будут отправлены автоматически.');
            const sending = _('Отправляем действие…');
            showProgress(pending.retries ? waiting : sending);
            const call=request.action==='rule_fetch'
                ? fetchCatalog(request.args.id,request.revision,pending.token)
                : submit(request.action,request.revision,JSON.stringify(request.args),request.apply,pending.token);
            return timed(call).then(checked).then(function(value) {
                if (mine !== sequence) return;
                pending.job=value.job;
                observations=0;
                remember();
                return poll();
            })
                .catch(function(error){
                    if (mine !== sequence) return;
                    if (busyReply(error.code) && Date.now() < pending.retryUntil) {
                        showProgress(waiting);
                        pending.retries = (pending.retries || 0) + 1;
                        remember();
                        timer = setTimeout(send, Math.min(1500, 250 * (2 ** Math.min(3, pending.retries - 1))));
                        return;
                    }
                    if(error.code)return timed(lookup(pending.token)).then(checked).then(function(found){
                        if(found.found){pending.job=found.job;remember();return poll();}
                        pending=null;request=null;remember();setBusy(false);failed(error);
                    }).catch(failed);
                    return find();
                });
        }
        return {
            busy:()=>busy,
            start:function(action,args,revision,apply){
                if(busy)return Promise.resolve();
                sequence++; if(timer)clearTimeout(timer);
                failures=0;
                request={action:action,args:args,revision:revision,apply:!!apply};
                pending={token:token(),retryUntil:Date.now()+retryWindow};
                remember();return send();
            },
            resume:function(){
                try{pending=JSON.parse(sessionStorage.getItem(storage)||'null');}catch(_){pending=null;}
                if(pending){request=pending.request || null;setBusy(true);return find();}return Promise.resolve();
            }
        };
    }
});
