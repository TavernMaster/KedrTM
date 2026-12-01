'use strict';
'require baseclass';
'require rpc';
'require ui';
'require routermanager.jobs_v13 as jobs';
'require routermanager.operation_v2 as operation';

const current=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'activation_current'});
const initialize=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'initialize'});
const preview=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'activation_preview'});
const submit=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'activation_submit',params:['revision','fingerprint','token']});
const lookup=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'activation_lookup',params:['token']});
const status=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'activation_status',params:['operation']});
const decide=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'activation_decide',params:['operation','decision']});
const terminal=['committed','rolled_back','aborted','launch_failed'];
const storage='kedrtm-first-activation';
const reasons={
    first_start_assign_catalogs_after_activation:_('Сначала уберите назначения правил. Их можно настроить после первого включения.'),
    first_start_disable_methods_before_activation:_('Перед первым включением отключите прокси. После проверки интернета их можно включить отдельно.'),
    first_start_existing_owner_requires_recovery:_('Ранее уже использовалась другая конфигурация. Требуется восстановление или перенос настроек.'),
    first_start_transport_or_legacy_owner_active:_('Работает другой обработчик трафика. Для переноса нужен отдельный сценарий.'),
    first_start_foreign_capture_requires_migration:_('Найдены правила другого обработчика трафика. Требуется перенос настроек.'),
    first_start_source_uses_proxy_dns:_('Исходный DNS зависит от прокси. Сначала восстановите обычный DNS.'),
    first_start_default_route_missing:_('Не найден рабочий маршрут через WAN.'),
    first_start_dnsmasq_ambiguous:_('Для первого включения нужна одна служба dnsmasq.'),
    first_start_dns_options_unsupported:_('Текущие настройки DNS требуют отдельной проверки.')
};
function timed(promise){
    let timer;
    return Promise.race([promise,new Promise((resolve,reject)=>{timer=setTimeout(()=>reject(new Error(_('Не удалось получить состояние.'))),12000);})])
        .then(jobs.checked).finally(()=>clearTimeout(timer));
}
function token(){
    const bytes=new Uint8Array(16);crypto.getRandomValues(bytes);
    return Array.from(bytes,value=>value.toString(16).padStart(2,'0')).join('');
}

return baseclass.extend({
    render:function(callbacks){
        callbacks=callbacks||{};
        const root=E('section',{'class':'kedrtm-activation','data-activation':'true'});
        let pending=null,busy=false,request=null,polling=false,progress;
        root.style.display='none';
        function endProgress(){progress?.end();progress=null;}
        function showProgress(message){progress??=operation.begin(_('Первое включение KedrTM'),message);progress.update(message);}
        function setBusy(value){busy=value;if(callbacks.lock)callbacks.lock(value);}
        function remember(){try{if(pending)sessionStorage.setItem(storage,JSON.stringify(pending));else sessionStorage.removeItem(storage);}catch(error){}}
        function button(label,action,kind){return E('button',{type:'button',class:'btn '+(kind||''),click:action},label);}
        function show(message,controls,kind){
            if(!busy||controls?.length)endProgress();
            else showProgress(message);
            root.style.display='';
            root.replaceChildren(E('h3',{},_('Первое включение KedrTM')),E('p',{class:'alert-message '+(kind||'notice')},message));
            if(controls&&controls.length)root.appendChild(E('div',{class:'kedrtm-actions'},controls));
        }
        function later(){setTimeout(()=>{if(root.isConnected)find();else endProgress();},1000);}
        function failed(){
            show(_('Связь с панелью прервалась. Проверяем уже отправленное действие; повторного запуска не будет.'),
                [button(_('Проверить состояние'),find)],'warning');
            later();
        }
        function finished(value,notify){
            const messages={committed:_('KedrTM включён. Теперь можно настроить прокси и правила.'),
                rolled_back:_('Прежние настройки DNS и маршрутизации восстановлены.'),
                aborted:_('Включение остановлено до изменения сети.'),launch_failed:_('Не удалось запустить включение. Сеть не изменена.')};
            pending=null;request=null;remember();setBusy(false);
            show(messages[value.phase],value.eligible?[button(_('Проверить возможность включения'),check)]:[],value.phase==='committed'?'notice':'warning');
            if(notify&&callbacks.done)callbacks.done(value);
        }
        function decision(value){
            const controls=root.querySelectorAll('button');controls.forEach(item=>{item.disabled=true;});
            showProgress(value==='confirm'?_('Сохраняем настройки…'):_('Восстанавливаем прежние настройки…'));
            // A reply may be lost after the intent was accepted. Observe the
            // same operation; never start another activation or auto-confirm.
            timed(decide(pending.operation,value)).then(find).catch(failed);
        }
        function display(value){
            if(terminal.includes(value.phase)){finished(value,busy);return;}
            setBusy(true);
            if(value.phase==='awaiting_confirmation'&&value.running&&value.confirmation_remaining>0){
                show(_('Проверьте интернет на устройстве в домашней сети. Без подтверждения прежние настройки вернутся автоматически. Осталось секунд: %d').format(value.confirmation_remaining),
                    [button(_('Интернет работает'),()=>decision('confirm'),'cbi-button-action'),
                     button(_('Откатить'),()=>decision('cancel'))],'warning');
            }else if(value.phase==='rollback_failed'){
                show(_('Восстановление ещё не подтверждено. Автоматическая проверка продолжается. Новое включение недоступно.'),
                    [button(_('Проверить состояние'),find)],'error');
            }else show(value.phase==='rolling_back'?_('Восстанавливаем прежний DNS и маршрутизацию…'):
                _('Проверяем DNS и включаем маршрутизацию. Дождитесь запроса подтверждения интернета…'));
            later();
        }
        function find(){
            if(polling||!pending)return Promise.resolve();
            polling=true;
            return timed(pending.operation?status(pending.operation):lookup(pending.token)).then(value=>{
                if(!root.isConnected){endProgress();return;}
                if(value.found===false){
                    show(_('Отправленное действие пока не найдено. Проверьте его состояние перед повторной отправкой.'),
                        [button(_('Проверить состояние'),find),...(request?[button(_('Отправить тот же запрос'),send)]:[])],'warning');
                    later();return;
                }
                pending.operation=value.operation;remember();display(value);
            }).catch(failed).finally(()=>{polling=false;});
        }
        function send(){
            setBusy(true);remember();
            show(_('Запускаем проверенное включение…'));
            return timed(submit(request.revision,request.fingerprint,pending.token)).then(value=>{
                pending.operation=value.operation;remember();return find();
            }).catch(()=>find());
        }
        function check(){
            if(busy)return;
            setBusy(true);show(_('Проверяем возможность первого включения…'));
            timed(initialize()).then(()=>timed(preview())).then(value=>{
                endProgress();
                setBusy(false);
                if(!value.available){show(reasons[value.reason]||_('Проверка первого включения не прошла. Проверьте WAN, DNS и службу восстановления.'),
                    [button(_('Повторить проверку'),check)],'warning');return;}
                ui.showModal(_('Включить KedrTM?'),[
                    E('p',{},_('KedrTM возьмёт на себя DNS и маршрутизацию. Сначала весь трафик пойдёт напрямую. Соединения могут переподключиться.')),
                    E('p',{},_('После включения проверьте интернет и подтвердите его работу в течение %d секунд. Иначе прежние настройки вернутся автоматически.').format(value.confirmation_seconds)),
                    E('div',{class:'right'},[button(_('Отмена'),()=>{ui.hideModal();offer();}),
                        button(_('Включить'),()=>{ui.hideModal();request=value;pending={token:token()};send();},'cbi-button-action')])]);
            }).catch(()=>{setBusy(false);show(_('Не удалось проверить возможность включения.'),[button(_('Повторить проверку'),check)],'warning');});
        }
        function offer(){show(_('Для начала включите маршрутизацию KedrTM. Прокси и правила можно настроить после проверки интернета.'),
            [button(_('Включить KedrTM'),check,'cbi-button-action')]);}
        function resume(){
            try{const saved=JSON.parse(sessionStorage.getItem(storage));
                if(saved&&((typeof saved.operation==='string'&&/^[a-f0-9]{32}$/.test(saved.operation))||
                    (typeof saved.token==='string'&&/^[a-f0-9]{32}$/.test(saved.token))))pending=saved;
            }catch(error){}
            if(pending){setBusy(true);find();return;}
            timed(current()).then(value=>{
                if(!root.isConnected)return;
                if(value.found&&!terminal.includes(value.phase)){pending={operation:value.operation};remember();setBusy(true);display(value);}
                else if(value.eligible)offer();
            }).catch(()=>show(_('Не удалось проверить состояние первого включения.'),[button(_('Проверить состояние'),resume)],'warning'));
        }
        setTimeout(resume,0);
        return root;
    }
});
