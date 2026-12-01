'use strict';
'require baseclass';
'require rpc';
'require routermanager.catalog_display_v1 as display';

const read=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'routing_conflicts',params:['operations']});

return baseclass.extend({
    render:function(options){
        options=options||{};
        const root=E('section',{class:'kedrtm-conflicts','aria-live':'polite'}),status=E('p'),details=E('div'),actions=E('div',{class:'kedrtm-actions'});
        let serial=0,busy=false,queued=false,timer;
        const reason={specific_catalog:_('более конкретная коллекция'),explicit_direct:_('явный DIRECT'),device_exception:_('исключение устройства'),
            first_rule:_('более раннее правило'),default_direct:_('DIRECT по умолчанию'),
            telegram_fallback:_('запасной маршрут Telegram'),udp_rejected:_('UDP/443 отклоняется'),disabled_method:_('метод выключен: соединение отклоняется'),
            incomplete_priority:_('победитель неизвестен: часть влияющих правил не проверена')};
        const refresh=E('button',{class:'btn',type:'button',click:()=>load()},_('Проверить пересечения'));
        function load(){
            if(busy){queued=true;return;}
            busy=true;refresh.disabled=true;const attempt=++serial;
            status.textContent=_('Проверяю пересечения назначенных правил…');details.replaceChildren();
            Promise.resolve().then(()=>read(JSON.stringify(options.operations?options.operations():[]))).then(result=>{
                if(attempt!==serial)return;
                if(!result||typeof result!=='object'||result.version!==1||!Array.isArray(result.conflicts)||result.error)
                    throw Error(result&&result.error||_('Анализ недоступен'));
                const conflicts=result.conflicts||[],labels=result.method_labels||{};
                const owned=result.semantics==='own_specific_first';
                status.className='alert-message '+(owned&&result.complete?'notice':conflicts.length?'warning':result.complete?'notice':'warning');
                status.textContent=conflicts.length?(owned?_('Исходные списки пересекаются: %d'):_('Найдены пересечения с разными методами: %d')).format(conflicts.length):
                    result.complete?_('В проверенных назначениях конфликтов не найдено.'):_('Подтверждённых конфликтов не найдено; проверка неполная.');
                details.appendChild(E('p',{},_('Проверено правил: %d из %d.').format(result.checked_catalogs,result.selected_catalogs)));
                details.appendChild(E('p',{},owned?
                    _('При маршрутизации области разделены: более конкретная коллекция получает приоритет. Без отдельного назначения она наследует совпадающий общий маршрут.'):
                    result.semantics==='own_direct_first'?
                    _('Явный DIRECT и исключения устройств побеждают обходы. Среди остальных совпадений выигрывает более раннее правило.'):
                    _('Показаны работающие правила Podkop: выигрывает более раннее совпадение. Приоритет DIRECT появится после перехода на собственное ядро KedrTM.')));
                if(result.draft)details.appendChild(E('p',{},_('Это проверка несохранённых изменений, сеть не изменена.')));
                conflicts.forEach(item=>{
                    const box=E('details'),cats=item.catalogs||[];
                    box.appendChild(E('summary',{},cats.map(display.label).join(' ↔ ')));
                    box.appendChild(E('p',{},cats.map(cat=>display.label(cat)+' → '+(cat.methods||[]).map(id=>labels[id]||id).join(', ')).join('; ')));
                    const list=E('ul');
                    (item.examples||[]).forEach(example=>{
                        const winner=example.decision||{},winnerCatalog=cats.find(cat=>cat.id===winner.catalog);
                        list.appendChild(E('li',{},[E('code',{},example.address),' · '+example.network.toUpperCase()+'/'+example.port+
                            ' · '+_('источник')+' '+example.source_ip+' → '+(labels[winner.method]||winner.method||'—')+
                            ' ('+(reason[winner.reason]||winner.reason||'—')+(winnerCatalog?'; '+display.label(winnerCatalog):'')+')']));
                    });
                    box.appendChild(list);details.appendChild(box);
                });
                if(conflicts.length)details.appendChild(E('p',{},owned?
                    _('Исходники сохраняются для обновлений. Изменить владельца можно через область коллекции в редакторе. Явный DIRECT и исключения устройств действуют внутри области владельца.'):
                    _('Чтобы убрать конфликт, назначьте один метод обоим правилам или удалите адрес из лишнего списка. ')+
                    (result.semantics==='own_direct_first'?_('Явный DIRECT используйте, когда адрес должен идти напрямую. Правило без назначения не является явным DIRECT-исключением.'):
                        _('В текущем режиме явный DIRECT ещё недоступен; само отсутствие назначения не гарантирует прямой путь.'))));
                if(!result.complete)details.appendChild(E('p',{class:'alert-message warning'},_('Часть правил не проверена полностью: недоступные списки, регулярные выражения, сложные условия или ограничение объёма. Отсутствие предупреждения не гарантирует отсутствия всех пересечений.')));
            }).catch(error=>{status.className='alert-message warning';status.textContent=_('Не удалось проверить пересечения. ')+String(error.message||error);})
                .finally(()=>{busy=false;refresh.disabled=false;if(queued){queued=false;if(root.isConnected)load();}});
        }
        root.refresh=function(){clearTimeout(timer);timer=setTimeout(()=>{if(root.isConnected)load();},350);};
        actions.appendChild(refresh);root.appendChild(status);root.appendChild(details);root.appendChild(actions);load();return root;
    }
});
