'use strict';
'require baseclass';
'require routermanager.rule_icons_v7 as icons';
'require rpc';
'require ui';
'require routermanager.jobs_v7 as jobs';
'require routermanager.catalog_display_v4 as display';

const inventory=rpc.declare({ nobatch: true,object:'luci.kedrtm',method:'routing_read'});
const initialize=rpc.declare({ nobatch: true,object:'luci.kedrtm',method:'initialize'});
const read=rpc.declare({ nobatch: true,object:'luci.kedrtm',method:'rule_read',params:['id']});
const syncStatus=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'rule_sync_status'});
const resolveSync=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'rule_sync_resolve',params:['proposal','stamp','choices']});
const mergePreview=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'rule_merge_preview'});
const preview=rpc.declare({ nobatch: true,object:'luci.kedrtm',method:'rule_preview',params:['id','revision','operation','field','value','rule_index']});
const previewPath=rpc.declare({ nobatch:true,object:'luci.kedrtm',method:'rule_path_preview',params:['id','revision','operation','field','value','rule_path']});
const labels={domain:_('Точные домены'),domain_suffix:_('Домены и поддомены'),ip_cidr:_('IP-адреса и подсети'),
    domain_keyword:_('Ключевые слова доменов'),domain_regex:_('Шаблоны доменов')};
const scopes={auto:_('Автоматически'),aggregate:_('Общий список'),category:_('Категория'),ecosystem:_('Экосистема'),
    provider:_('Инфраструктура'),service:_('Конкретный сервис')};
const collectionLabels={Custom:_('Пользовательские'),Categories:_('Общие'),Streaming:_('Видео'),
    Messaging:_('Мессенджеры'),Games:_('Игры'),Social:_('Соцсети'),Ecosystems:_('Экосистемы'),
    Cloud:_('Облако'),Regions:_('Регионы'),AI:_('ИИ'),Development:_('Разработка')};
const byTitle=new Intl.Collator(undefined,{numeric:true,sensitivity:'base'});

function addressLabel(label){
    const value=label?.trim()||'';
    const ipv4=/^((?:\d{1,3}\.){3}\d{1,3})(?:\/\d{1,2})?$/.exec(value);
    if(ipv4 && ipv4[1].split('.').every(part=>Number(part)<=255))return value;
    if(value.includes(':') && /^[0-9a-f:]+(?:\/\d{1,3})?$/i.test(value))return value;
    return '';
}

return baseclass.extend({
    load:function(){return inventory().then(jobs.checked);},
    render:function(data){
        const root=E('div',{class:'kedrtm-catalog-own'});
        const search=E('input',{type:'search','data-edit':'true',placeholder:_('Поиск правил'),'aria-label':_('Поиск правил')}),
            category=E('select',{'data-edit':'true','aria-label':_('Категория')}),
            results=E('ul',{class:'kedrtm-rule-results','aria-label':_('Правила')}),
            sources=E('select',{'data-edit':'true','data-catalog-source':'true','aria-label':_('Источник правила')}),
            heading=E('div',{class:'kedrtm-rule-editor-title'}), content=E('div',{class:'kedrtm-rule-editor-content'}),
            operation=E('div',{class:'kedrtm-rule-operation'}), toolbar=E('div',{class:'kedrtm-rules-toolbar'});
        const syncInfo=E('p',{'data-sync-status':'true'},_('Проверяем расписание обновлений…'));
        const syncChoices=E('div',{'aria-live':'polite','data-sync-choices':'true'});
        const decisionMessage=E('div',{role:'status'});
        let displayedChoices='';
        function showSyncChoices(catalogs){
            const pending=catalogs.flatMap(row=>row.conflict?[row.conflict]:[]);
            const signature=JSON.stringify(pending);
            if(signature===displayedChoices)return;
            displayedChoices=signature;
            syncChoices.replaceChildren(...pending.map(conflict=>{
                const fields=conflict.questions.map(question=>{
                    const choice=E('select',{},[E('option',{value:''},_('Выберите правило')),
                        ...question.catalogs.map(item=>E('option',{value:item.id},item.label))]);
                    return {choice,label:E('label',{class:'kedrtm-field'},[E('code',{},question.value),choice])};
                });
                const message=E('p',{role:'status'});
                const save=E('button',{class:'btn cbi-button-action',type:'button',disabled:true,click:()=>{
                    save.disabled=true;
                    fields.forEach(({choice})=>{choice.disabled=true;});
                    resolveSync(conflict.proposal,conflict.stamp,JSON.stringify(fields.map(({choice})=>choice.value)))
                        .then(jobs.checked).then(()=>{
                            decisionMessage.textContent=_('Выбор сохранён. Источник обновится при следующей проверке.');
                            return refreshSync();
                        }).catch(error=>{
                            message.textContent=String(error.message||error);
                            fields.forEach(({choice})=>{choice.disabled=false;});
                            save.disabled=false;
                        });
                }},_('Сохранить выбор'));
                fields.forEach(({choice})=>choice.addEventListener('change',()=>{
                    save.disabled=fields.some(field=>!field.choice.value);
                }));
                return E('section',{class:'cbi-section'},[E('h3',{},_('В каком правиле оставить адрес?')),
                    ...fields.map(({label})=>label),save,message]);
            }));
        }
        let syncSnapshot=null;
        function showSync(){
                const value=syncSnapshot;
                if(!value)return;
                const messages={not_started:_('Служба автообновления ещё не запускалась.'),
                    updated:_('Последнее автообновление применено.'),idle:_('Автообновление работает по расписанию.'),
                    inactive:_('Автообновление ожидает включения маршрутизации.'),
                    waiting_for_active_owner:_('Автообновление ожидает включения маршрутизации.'),
                    waiting_for_working_slots:_('Автообновление ещё не включено для текущей конфигурации.'),
                    waiting_for_storage:_('Обновление отложено: недостаточно места или требуется проверка истории.'),
                    waiting_for_memory:_('Обновление отложено: роутеру сейчас не хватает свободной памяти.'),
                    pending:_('Обновление не завершено. Повторим позже.'),recovered:_('Прерванное обновление восстановлено.')};
                const row=(value.catalogs||[]).find(item=>item.id===selected()),parts=[value.publication_pending
                    ?_('Идёт применение или восстановление обновления.'):messages[value.worker_phase]||messages.pending];
                if(row && row.last_success)parts.push(_('Источник проверен:')+' '+new Date(row.last_success*1000).toLocaleString());
                if(row && row.phase==='failed')parts.push(row.failure==='storage'
                    ?_('Не хватает свободного места для обновления. Действующие правила сохранены.'):row.failure==='overlay'
                    ?_('Источник изменился: проверьте сохранённые правки.'):_('Источник пока недоступен. Повторим проверку.'));
                if(row && row.prepared)parts.push(_('Обновление подготовлено и ожидает применения.'));
                if(value.retrying && value.next_retry)parts.push(_('Следующая попытка:')+' '+new Date(value.next_retry*1000).toLocaleString());
                syncInfo.textContent=parts.join(' ');
        }
        function refreshSync(){
            return syncStatus().then(jobs.checked).then(value=>{
                syncSnapshot=value;
                showSyncChoices(value.catalogs||[]);
                showSync();
            }).catch(()=>{syncInfo.textContent=_('Не удалось прочитать расписание обновлений.');});
        }
        let current=null, model=data, wanted=null, loading=0, resumed=false, groups=[], chosen=null;
        let catalogRequest=Promise.resolve(), previewing=false, descending=false;
        function selected(){return sources.value;}
        function active(){return model.core && model.core.phase==='active' && model.core.api_ready && model.core.capture_applied;}
        function fail(error){operation.replaceChildren(E('p',{class:'alert-message error'},String(error.message||error)));}
        function lockEditors(busy){root.querySelectorAll('[data-edit]').forEach(control=>{control.disabled=busy;});}
        const observer=jobs.observer(operation,{
            lock:lockEditors,
            done:function(result){
                resumed=true;
                if(result.reason==='duplicate_rule_name'){
                    wanted=null;
                    fail(_('Правило с таким названием уже существует.'));
                    return;
                }
                if(result.phase==='ready'){openCached();return;}
                if(['applied','saved','unchanged','rolled_back'].includes(result.phase))
                    inventory().then(jobs.checked).then(fresh=>{
                        model=fresh;choices(wanted||selected());wanted=null;showSync();return openCached();
                    }).catch(fail);
            }
        });
        function choices(value){
            groups=display.group(model.categories).map(group=>{
                const address=addressLabel(group.name)||addressLabel(group.label);
                const collection=address?_('IP-адреса'):
                    Object.hasOwn(collectionLabels,group.collection)?collectionLabels[group.collection]:group.collection;
                const title=address?_('IP-правило'):group.name||group.label;
                return {...group,title,collectionLabel:collection,address,
                    index:[title,collection,group.label,group.collection,...group.sources.map(item=>item.id)].join(' ').toLowerCase()};
            }).sort((a,b)=>byTitle.compare(a.title,b.title));
            const previous=category.value;
            const categories=[...new Set(groups.map(group=>group.collectionLabel))].sort((a,b)=>a.localeCompare(b));
            category.replaceChildren(E('option',{value:''},_('Все категории')),
                ...categories.map(name=>E('option',{value:name},name)));
            if(categories.includes(previous))category.value=previous;
            chosen=groups.find(item=>item.id===value || item.sources.some(source=>source.id===value))||groups[0];
            if(wanted && chosen){
                search.value='';
                if(category.value && category.value!==chosen.collectionLabel)category.value=chosen.collectionLabel;
            }
            sourceChoices(value);
            drawResults();
            if(wanted){
                const item=results.querySelector('[aria-current=true]')?.getBoundingClientRect();
                const box=results.getBoundingClientRect();
                if(item && item.bottom>box.bottom)results.scrollTop+=item.bottom-box.bottom+8;
                if(item && item.top<box.top)results.scrollTop+=item.top-box.top-8;
            }
        }
        function sourceChoices(value){
            const items=chosen?.sources||[];
            sources.replaceChildren(...items.map(item=>E('option',{value:item.id},
                addressLabel(item.label||item.id)?_('Локальный источник'):display.source(item))));
            if(items.some(item=>item.id===value))sources.value=value;
            else if(items.some(item=>item.id===chosen.id))sources.value=chosen.id;
            sources.hidden=items.length<2;
            heading.replaceChildren(...(chosen?[icons.rule(display.primary(chosen)),E('div',{},[
                E('h3',{},chosen.title),E('small',{},chosen.address||chosen.collectionLabel)])]:[]));
        }
        function drawResults(){
            const terms=search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
            const matches=groups.filter(group=>(!category.value||group.collectionLabel===category.value) &&
                terms.every(term=>group.index.includes(term)));
            if(descending)matches.reverse();
            const rows=matches.map(group=>E('li',{},E('button',{type:'button','data-edit':'true',
                'data-rule-pick':group.id,'aria-current':String(chosen===group),click:event=>{
                    if(chosen===group)return;
                    results.querySelector('[aria-current=true]')?.setAttribute('aria-current','false');
                    event.currentTarget.setAttribute('aria-current','true');
                    chosen=group;
                    operation.replaceChildren();
                    sourceChoices();showSync();openCached();
                }},[icons.rule(display.primary(group)),E('span',{},[E('strong',{},group.title),
                    E('small',{},group.address||group.collectionLabel)])])));
            results.replaceChildren(...(rows.length?rows:[E('li',{class:'kedrtm-rule-placeholder'},_('Правила не найдены'))]));
        }
        function text(value){return (Array.isArray(value)?value:[value]).join('\n');}
        function conditions(rule){return ['network','port','port_range','source_port','source_port_range','source_ip_cidr','invert']
            .filter(key=>rule[key]!=null).map(key=>key+': '+text(rule[key]).replace(/\n/g,', ')).join(' · ');}
        function rules(target,ruleset,editable,delegation){
            target.replaceChildren();
            delegation=delegation||{fields:[],owners:[]};
            const owners=new Map((delegation.owners||[]).map(owner=>[owner.id,owner.label]));
            const fields=new Map(),protectedPaths=new Set();
            for(const row of delegation.fields||[]){
                fields.set(row.path.join('.')+':'+row.field,row);
                if(row.hidden)row.path.forEach((_,index)=>protectedPaths.add(row.path.slice(0,index+1).join('.')));
            }
            function ownerNames(ids){return (ids||[]).map(id=>owners.get(id)||id).join(', ');}
            function children(container,list,parent){
              (list||[]).forEach((rule,index)=>{
                const path=parent.concat(index),number=path.map(value=>value+1).join('.');
                const box=E('section',{class:'kedrtm-rule-block'+(parent.length?' kedrtm-rule-child':'')},[
                    E('h4',{class:'kedrtm-rule-title'},[icons.rule(rule.type==='logical'?{scope:'category'}:null),_('Список')+' '+number])]);
                const note=conditions(rule);if(note)box.appendChild(E('p',{class:'kedrtm-rule-note'},note));
                let shown=false;
                Object.keys(labels).forEach(field=>{
                    if(rule[field]==null)return;shown=true;
                    const caption=E('label',{class:'kedrtm-rule-address-field'},[E('span',{},labels[field])]);
                    const area=E('textarea',{rows:8,spellcheck:'false','data-edit':'true','data-field':field,'data-rule':index,'data-path':JSON.stringify(path)});
                    area.value=text(rule[field]);area.readOnly=!editable || rule.type==='logical';
                    caption.appendChild(area);box.appendChild(caption);
                    const delegated=fields.get(path.join('.')+':'+field);
                    if(delegated?.hidden)box.appendChild(E('p',{'data-delegated-note':'true'},
                        _('Скрыто адресов, переданных другим коллекциям:')+' '+delegated.hidden+' · '+ownerNames(delegated.owners)));
                    if(delegated?.conditional)box.appendChild(E('p',{class:'alert-message warning','data-conditional-note':'true'},
                        _('Шаблон может быть передан частично: учитываются протокол, порт и другие условия. Исходный шаблон сохранён.')+
                        (delegated.conditional_owners?.length?' '+ownerNames(delegated.conditional_owners):'')));
                    if(editable && rule.type!=='logical')box.appendChild(E('button',{class:'btn cbi-button-action',type:'button','data-edit':'true',
                        click:()=>check('replace',field,area.value,path)},_('Проверить изменения')));
                });
                if(rule.type==='logical'){
                    shown=true;
                    const nested=E('div',{class:'kedrtm-rule-children'});
                    const detail=E('details',{},[E('summary',{},
                        (rule.mode==='and'?_('Все условия одновременно (AND)'):_('Любое условие (OR)'))+
                        (rule.invert?' · '+_('Исключение (НЕ)'):'')),nested]);
                    lazy(detail,()=>children(nested,rule.rules,path));
                    box.appendChild(detail);
                }
                if(!shown)box.appendChild(E('p',{},_('Дополнительное условие без списка адресов.')));
                if(editable&&!protectedPaths.has(path.join('.')))box.appendChild(E('button',{class:'btn cbi-button-remove',type:'button','data-edit':'true',
                    click:()=>check('remove_rule','','',path)},_('Удалить условие')));
                container.appendChild(box);
              });
            }
            children(target,ruleset.rules,[]);
            if(!ruleset.rules || !ruleset.rules.length)target.appendChild(E('p',{},_('Список пуст. Добавьте адреса ниже.')));
        }
        function lazy(details,populate){
            function open(){
                if(!details.open)return;
                details.removeEventListener('toggle',open);
                populate();
                if(observer.busy())details.querySelectorAll('[data-edit]').forEach(control=>{control.disabled=true;});
            }
            details.addEventListener('toggle',open);
        }
        function openCached(){
            const sequence=++loading,ident=selected();current=null;
            if(!ident){content.replaceChildren(E('p',{class:'kedrtm-rule-placeholder'},_('Правил ещё нет. Создайте первое правило.')));return Promise.resolve();}
            content.replaceChildren(E('p',{class:'kedrtm-rule-placeholder',role:'status'},_('Открываем список…')));
            catalogRequest=catalogRequest.then(async()=>{
                if(sequence!==loading)return;
                const reply=await read(ident);
                if(sequence!==loading || selected()!==ident)return;
                if(reply?.source_missing){
                    content.replaceChildren(E('p',{class:'kedrtm-rule-placeholder'},_('Источник ещё не загружен.')),
                        E('button',{class:'btn cbi-button-action',type:'button','data-edit':'true',click:load},_('Загрузить источник')));
                    if(observer.busy())lockEditors(true);
                    return;
                }
                const value=jobs.checked(reply);
                if(value.policy_revision!==model.revision){
                    const fresh=jobs.checked(await inventory());
                    if(sequence!==loading)return;
                    model=fresh;choices(ident);showSync();
                    if(selected()!==ident){openCached();return;}
                    if(fresh.revision!==value.policy_revision)throw Error(_('Политика изменилась. Повторите открытие правила.'));
                }
                current=value;
                const boxes=E('div');rules(boxes,value.editor_ruleset||value.ruleset,true,value.delegation);
                content.replaceChildren(E('p',{class:'kedrtm-rule-note'},value.kind==='upstream'
                    ?_('Внешний список. Ваши правки сохраняются при обновлении источника.'):_('Собственный список адресов.')),boxes);
                if(value.delegation?.hidden)content.prepend(E('p',{'data-delegation-summary':'true'},
                    _('Переданные адреса скрыты из редактора и сохранятся при изменении видимых строк.')));
                if(value.delegation?.issues?.length)content.prepend(E('p',{class:'alert-message warning','data-projection-incomplete':'true'},
                    _('Часть источников недоступна или слишком сложна для полного отображения исключений. Непроверенные исходные адреса сохранены.')));
                if(value.delegation&&(value.delegation.hidden||value.delegation.conditional_fields||value.delegation.issues?.length)){
                    const source=E('div');
                    const detail=E('details',{'data-original-addresses':'true'},[
                        E('summary',{},_('Исходные адреса — только просмотр')),source]);
                    lazy(detail,()=>rules(source,value.ruleset,false));
                    content.appendChild(detail);
                }
                const scope=E('select',{'data-edit':'true','data-ownership-scope':'true'},
                    Object.entries(scopes).map(([id,label])=>E('option',{value:id},label)));
                scope.value=value.ownership_scope_explicit?value.ownership_scope:'auto';
                content.appendChild(E('details',{'data-ownership-settings':'true'},[
                    E('summary',{},_('Приоритет при автообновлении')),
                    E('p',{},_('Совпавший адрес остаётся в более конкретном правиле. Если затронуто созданное вручную правило, решение выбираете вы.')),
                    E('label',{class:'kedrtm-field'},[_('Тип правила'),scope]),
                    E('button',{class:'btn',type:'button','data-edit':'true',click:()=>confirmJob(
                        _('Изменить тип правила?'),'rule_scope',{id:ident,scope:scope.value},current.policy_revision)},_('Сохранить тип'))]));
                const kind=E('select',{'data-edit':'true'},Object.keys(labels).map(field=>E('option',{value:field},labels[field])));
                kind.value='domain_suffix';
                const additions=E('textarea',{rows:5,spellcheck:'false','data-edit':'true',placeholder:_('Новые адреса, по одному на строку')});
                const add=E('button',{class:'btn cbi-button-action',type:'button','data-edit':'true',
                    click:()=>check('add_rule_many',kind.value,additions.value,-1)},_('Проверить новые адреса'));
                const controls=[add];
                if(value.kind==='upstream')controls.push(E('button',{class:'btn',type:'button','data-edit':'true',click:()=>{
                    confirmJob(_('Обновить внешний список?'),'rule_refresh',{id:ident,revision:value.revision},value.policy_revision);
                }},_('Обновить источник')));
                content.appendChild(E('section',{class:'kedrtm-rule-block kedrtm-rule-add-addresses'},[
                    E('h4',{},_('Добавить адреса')),E('label',{class:'kedrtm-rule-address-field'},[_('Тип адресов'),kind]),
                    additions,E('div',{class:'kedrtm-rules-toolbar'},controls)]));
                if(observer.busy())lockEditors(true);
            }).catch(error=>{
                if(sequence!==loading)return;
                content.replaceChildren(E('p',{class:'kedrtm-rule-placeholder'},_('Не удалось открыть правило.')),
                    E('button',{class:'btn',type:'button','data-edit':'true',click:openCached},_('Повторить')));
                fail(error);
            });
            return catalogRequest;
        }
        function load(event){
            if(observer.busy()||!selected())return;
            const ident=selected(),sequence=loading,button=event.currentTarget;
            button.disabled=true;
            inventory().then(jobs.checked).then(fresh=>{
                if(sequence!==loading)return;
                model=fresh;choices(ident);
                if(selected()===ident)return observer.start('rule_fetch',{id:ident},model.revision,false);
                return openCached();
            }).catch(error=>{if(sequence===loading)fail(error);}).finally(()=>{
                if(!observer.busy())button.disabled=false;
            });
        }
        function confirmJob(title,action,args,revision,previewContent){
            const selected=(model.categories||[]).find(item=>item.id===args.id);
            const apply=active() && (action==='rule_scope' || selected && (selected.tcp.explicit || selected.udp.explicit));
            const children=previewContent?[previewContent]:[];
            children.push(E('p',{},apply
                ?_('При применении интернет-соединения устройств переподключатся. Игровая сессия может прерваться.')
                :_('Настройки сохранятся без изменения работающей сети.')),
                E('div',{class:'right'},[E('button',{class:'btn',click:ui.hideModal},_('Отмена')),' ',
                    E('button',{class:'btn cbi-button-action',click:function(){ui.hideModal();observer.start(action,args,revision,!!apply);}},
                        apply?_('Применить'):_('Сохранить настройки'))]));
            ui.showModal(title,children);
        }
        function check(action,field,value,index){
            if(!current||observer.busy()||previewing)return;
            const ident=selected(),revision=current.revision,opened=current;
            const nested=Array.isArray(index);
            previewing=true;
            content.setAttribute('aria-busy','true');
            const request=nested?previewPath(ident,revision,action,field,value,JSON.stringify(index)):preview(ident,revision,action,field,value,index);
            request.then(jobs.checked).then(checked=>{
                if(current!==opened||observer.busy())return;
                const candidate=E('div');rules(candidate,checked.editor_ruleset||checked.ruleset,false,checked.delegation);
                const args={id:ident,revision:revision,operation:action,field:field,value:value};
                if(nested)args.rule_path=index;else args.rule_index=index;
                confirmJob(_('Изменения проверены'),nested?'rule_edit_path':'rule_edit',args,checked.policy_revision,candidate);
            }).catch(error=>{if(current===opened)fail(error);}).finally(()=>{
                previewing=false;content.removeAttribute('aria-busy');
            });
        }
        function create(){
            if(observer.busy())return;
            const name=E('input',{type:'text',maxlength:119,placeholder:_('Название правила')}),
                collection=E('input',{type:'text',maxlength:64,value:'Custom',list:'kedrtm-rule-collections'}),
                collections=E('datalist',{id:'kedrtm-rule-collections'},
                    [...new Set(['Custom',...groups.map(group=>group.collection)])].sort().map(value=>E('option',{value}))),
                kind=E('select',{},Object.keys(labels).map(field=>E('option',{value:field},labels[field]))),
                area=E('textarea',{rows:10,spellcheck:'false',placeholder:_('Один домен или IP на строку')});kind.value='domain_suffix';
            const feedback=E('p', {class:'alert-message warning',role:'status'});
            const file=E('input',{type:'file',accept:'.svg,.webp,.png,image/svg+xml,image/webp,image/png'});
            const iconPreview=E('span',{class:'kedrtm-rule-title'});
            const iconFeedback=E('p',{class:'alert-message warning',role:'status',hidden:true});
            const clear=E('button',{type:'button',class:'btn',hidden:true,click:()=>{
                file.value='';
                readIcon();
            }},_('Убрать иконку'));
            let iconData=null;
            const submit=E('button',{type:'button',class:'btn cbi-button-action',click:()=>{
                if(!name.value.trim()){name.focus();return;}
                if(display.matchingName(groups,name.value)){
                    feedback.textContent=_('Правило с таким названием уже существует.');
                    feedback.hidden=false;
                    name.focus();
                    return;
                }
                const id='list_'+Date.now().toString(16)+'_'+Math.floor(Math.random()*0xffffff).toString(16);
                const args={id,label:name.value.trim(),collection:collection.value.trim()||'Custom',
                    field:kind.value,text:area.value};
                if(iconData)args.icon=iconData;
                file.disabled=clear.disabled=submit.disabled=true;
                const ready=model.revision?Promise.resolve({revision:model.revision}):initialize().then(jobs.checked);
                ready.then(value=>{
                    model.revision=value.revision;
                    wanted=id;
                    ui.hideModal();
                    observer.start('rule_create',args,model.revision,false);
                }).catch(error=>{file.disabled=clear.disabled=submit.disabled=false;fail(error);});
            }},_('Добавить'));
            async function readIcon(){
                const selected=file.files[0];
                iconData=null;
                iconPreview.replaceChildren();
                iconFeedback.hidden=true;
                clear.hidden=!selected;
                submit.disabled=!!selected;
                if(!selected)return;
                try {
                    const data=await icons.readFile(selected);
                    if(file.files[0]!==selected)return;
                    iconData=data;
                    iconPreview.appendChild(icons.preview(data));
                    submit.disabled=false;
                }catch(error){
                    if(file.files[0]!==selected)return;
                    iconFeedback.textContent=error.message;
                    iconFeedback.hidden=false;
                }
            }
            file.addEventListener('change',readIcon);
            feedback.hidden=true;
            name.addEventListener('input',()=>{feedback.hidden=true;});
            ui.showModal(_('Добавить правило'),[E('label',{class:'kedrtm-field'},[_('Название'),name]),
                E('label',{class:'kedrtm-field'},[_('Коллекция'),collection]),collections,
                E('label',{class:'kedrtm-field'},[E('span',{class:'kedrtm-rule-title'},
                    [iconPreview,_('Иконка (SVG, WebP или PNG)')]),file]),clear,iconFeedback,
                E('label',{class:'kedrtm-field'},[_('Тип адресов'),kind]),area,feedback,
                E('div',{class:'right'},[E('button',{class:'btn',click:ui.hideModal},_('Отмена')),' ',submit])]);
        }
        function merge(){
            if(observer.busy())return;
            mergePreview().then(jobs.checked).then(value=>{
                const rows=[E('p',{},_('Повторяющиеся коллекции одного сервиса можно объединить. Источники, их обновления и ваши правки сохранятся.'))];
                const names={method:_('метод'),dns:_('DNS'),exclude_devices:_('исключения устройств'),
                    force_tcp:_('принудительный TCP'),assignment_presence:_('назначение метода'),
                    fakeip:_('режим DNS/FakeIP'),routing_priority:_('порядок маршрутов')};
                names.ownership_scope=_('область владения');
                (value.families||[]).forEach(family=>{
                    const category=(model.categories||[]).find(item=>item.id===family.id);
                    const box=E('section',{class:'cbi-section'},[E('h4',{},display.label(category||{id:family.id})),
                        E('p',{},family.members.map(id=>display.source((model.categories||[]).find(item=>item.id===id)||{id})).join(' + '))]);
                    if(family.compatible)box.appendChild(E('button',{class:'btn cbi-button-action',type:'button',click:()=>{
                        wanted=family.id;
                        confirmJob(_('Объединить коллекции?'),'rule_merge',{id:family.id},value.revision);
                    }},_('Объединить')));
                    else {
                        const fields=[...new Set((family.conflicts||[]).flatMap(row=>row.different_options||[]))];
                        box.appendChild(E('p',{class:'alert-message warning'},_('Сначала устраните различия в распределении:')+' '+
                            fields.map(field=>names[field]||field).join(', ')));
                    }
                    rows.push(box);
                });
                if(!(value.families||[]).length)rows.push(E('p',{},_('Повторяющихся коллекций известных сервисов нет.')));
                rows.push(E('div',{class:'right'},E('button',{class:'btn',click:ui.hideModal},_('Закрыть'))));
                ui.showModal(_('Объединение правил'),rows);
            }).catch(fail);
        }
        choices();
        search.addEventListener('input',drawResults);
        category.addEventListener('change',drawResults);
        sources.addEventListener('change',()=>{operation.replaceChildren();showSync();openCached();});
        const order=E('button',{class:'btn',type:'button','data-edit':'true','aria-label':_('Сортировка по названию'),click:()=>{
            descending=!descending;order.textContent=descending?_('Я → А'):_('А → Я');drawResults();
        }},_('А → Я'));
        toolbar.appendChild(E('button',{class:'btn cbi-button-action',type:'button','data-edit':'true',click:create},_('Добавить правило')));
        toolbar.appendChild(E('button',{class:'btn',type:'button','data-edit':'true',click:merge},_('Объединить дубликаты')));
        toolbar.appendChild(E('button',{class:'btn',type:'button',click:refreshSync},_('Проверить автообновление')));
        root.append(E('header',{class:'kedrtm-rules-header'},[E('h2',{},_('Правила')),toolbar]),
            decisionMessage,syncChoices,E('div',{class:'kedrtm-rules-workspace'},[
                E('aside',{class:'kedrtm-rules-nav','aria-label':_('Каталог правил')},[
                    E('div',{class:'kedrtm-rule-filters'},[search,category,order]),results]),
                E('section',{class:'kedrtm-rule-editor'},[E('header',{class:'kedrtm-rule-editor-header'},[heading,sources]),
                    syncInfo,operation,content]) ]));
        root.refresh=refreshSync;
        root.openCreate=create;
        refreshSync();
        observer.resume().then(()=>{if(!resumed && !observer.busy())openCached();});return root;
    }
});
