'use strict';
'require baseclass';
'require rpc';
'require ui';

const submit = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_submit', params: ['action','revision','arguments','apply','token'] });
const fetchCatalog = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'rule_fetch', params: ['id','revision','token'] });
const status = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_status', params: ['job'] });
const lookup = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_lookup', params: ['token'] });
const recover = rpc.declare({ nobatch: true, object: 'luci.kedrtm', method: 'job_recover', params: ['job'] });
const safe = ['applied','saved','ready','unchanged','rolled_back','rejected','launch_failed'];

function overlapMessage(value) {
    const details = (value.overlaps || []).map(item => item.value + ' · ' + (item.label || item.catalog));
    return _('Адреса уже есть в других правилах.') + (details.length ? ' ' + details.join(', ') : '');
}

function checked(value) {
    if (!value || typeof value!=='object' || Array.isArray(value) || value.error) {
        const error = new Error(['rule_overlap', 'catalog_overlap'].includes(value?.error) ? overlapMessage(value) :
            value===6?_('Недостаточно прав для этого действия.'):value && value.error === 'operation_busy'
            ? _('Сейчас выполняется другое действие. Дождитесь его завершения.')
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
    observer: function(target, callbacks) {
        callbacks = callbacks || {};
        let pending = null, busy = false, failures = 0, request = null, timer = null, sequence = 0;
        const storage = 'kedrtm-policy-job';
        function setBusy(value) { busy=value; if(callbacks.lock) callbacks.lock(value); }
        function remember() { try { if(pending) sessionStorage.setItem(storage,JSON.stringify(pending)); else sessionStorage.removeItem(storage); } catch (_) {} }
        function retryButton() { return E('button',{class:'btn',type:'button',click:find},_('Проверить состояние')); }
        function failed(error) {
            target.replaceChildren(E('p',{class:'alert-message warning'},String(error.message || error)),retryButton());
        }
        function finish(value) {
            sequence++; if(timer)clearTimeout(timer);
            const messages = { applied:_('Настройки применены. Проверьте работу приложений.'),
                saved:_('Настройки сохранены. Маршрутизация ещё не применена.'),
                ready:_('Правило загружено.'), unchanged:_('Изменений нет.'),
                rolled_back:_('Изменение не применилось. Предыдущие настройки восстановлены.'),
                rejected:_('Действие отклонено. Обновите настройки и повторите проверку.'),
                launch_failed:_('Не удалось запустить действие.') };
            target.replaceChildren(E('p',{class:'alert-message '+(['applied','saved','ready','unchanged'].includes(value.phase)?'notice':'warning')},
                ['rule_overlap', 'catalog_overlap'].includes(value.reason) ? overlapMessage(value) : messages[value.phase]));
            pending=null; request=null; remember(); setBusy(false);
            if(callbacks.done) callbacks.done(value);
        }
        function poll() {
            const mine=sequence;
            return timed(status(pending.job)).then(checked).then(function(value) {
                if(mine!==sequence)return;
                failures=0;
                if(safe.includes(value.phase) && !value.running) { finish(value); return; }
                if(!value.running && ['interrupted','rollback_failed'].includes(value.phase)) {
                    target.replaceChildren(E('p',{class:'alert-message warning'},_('Действие прервалось. Требуется проверка и восстановление.')),
                        E('button',{class:'btn',type:'button',click:function(){
                            ui.showModal(_('Восстановить настройки?'),[E('p',{},_('KedrTM проверит текущее состояние и при необходимости вернёт прежние настройки. Интернет-соединения устройств могут переподключиться.')),
                                E('div',{class:'right'},[E('button',{class:'btn',click:ui.hideModal},_('Отмена')),' ',
                                    E('button',{class:'btn cbi-button-action',click:function(){ui.hideModal();timed(recover(pending.job)).then(checked).then(()=>poll()).catch(failed);}},_('Восстановить'))])]);
                        }},_('Проверить и восстановить')));
                    return;
                }
                target.replaceChildren(E('p',{},value.phase==='preparing'?_('Проверяем настройки и загружаем списки…'):
                    value.phase==='applying'?_('Применяем маршрутизацию. Соединения переподключаются…'):
                    value.phase==='recovering'||value.phase==='rolling_back'?_('Проверяем и восстанавливаем настройки…'):_('Выполняем действие…')));
                timer=setTimeout(poll,1000);
            }).catch(function(error){
                failed(error);
                if(++failures<=5)timer=setTimeout(find,2000);
            });
        }
        function find() {
            if(!pending)return Promise.resolve();
            if(pending.job)return poll();
            const mine=sequence;
            return timed(lookup(pending.token)).then(checked).then(function(value){
                if(mine!==sequence)return;
                if(value.found){pending.job=value.job;remember();return poll();}
                target.replaceChildren(E('p',{class:'alert-message warning'},_('Действие пока не найдено. Повторная отправка использует тот же идентификатор.')),
                    request?E('button',{class:'btn',type:'button',click:send},_('Повторить отправку')):
                        E('button',{class:'btn',type:'button',click:function(){pending=null;remember();setBusy(false);if(callbacks.done)callbacks.done({phase:'rejected'});}},_('Обновить настройки')),
                    retryButton());
            }).catch(failed);
        }
        function send() {
            setBusy(true);
            target.replaceChildren(E('p',{},_('Отправляем действие…')));
            const call=request.action==='rule_fetch'
                ? fetchCatalog(request.args.id,request.revision,pending.token)
                : submit(request.action,request.revision,JSON.stringify(request.args),request.apply,pending.token);
            return timed(call).then(checked).then(function(value){pending.job=value.job;remember();return poll();})
                .catch(function(error){
                    if(error.code==='operation_busy'){pending=null;request=null;remember();setBusy(false);failed(error);return;}
                    if(error.code)return timed(lookup(pending.token)).then(checked).then(function(found){
                        if(found.found){pending.job=found.job;remember();return poll();}
                        pending=null;request=null;remember();setBusy(false);failed(error);
                    }).catch(failed);
                    failed(new Error(_('Ответ не получен. Действие могло продолжиться; проверяем его по идентификатору.')));return find();
                });
        }
        return {
            busy:()=>busy,
            start:function(action,args,revision,apply){
                if(busy)return Promise.resolve();
                sequence++; if(timer)clearTimeout(timer);
                request={action:action,args:args,revision:revision,apply:!!apply};pending={token:token()};remember();return send();
            },
            resume:function(){
                try{pending=JSON.parse(sessionStorage.getItem(storage)||'null');}catch(_){pending=null;}
                if(pending){setBusy(true);return find();}return Promise.resolve();
            }
        };
    }
});
