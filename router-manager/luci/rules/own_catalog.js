'use strict';
'require baseclass';
'require routermanager.rule_icons_v13 as icons';
'require rpc';
'require ui';
'require routermanager.jobs_v16 as jobs';
'require routermanager.catalog_display_v7 as display';
'require routermanager.proxy_card_v24 as proxyCard';
'require routermanager.geoip_v2 as geoip';

const inventory=rpc.declare({ nobatch: true,object:'luci.kedrtm',method:'routing_read'});
const initialize=rpc.declare({ nobatch: true,object:'luci.kedrtm',method:'initialize'});
const read=rpc.declare({ nobatch: true,object:'luci.kedrtm',method:'rule_read',params:['id']});
const saveDetails=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'rule_details_save',
    params:['id','revision','label','collection','icon']});
const syncStatus=rpc.declare({nobatch:true,object:'luci.kedrtm',method:'rule_sync_status'});
const preview=rpc.declare({ nobatch: true,object:'luci.kedrtm',method:'rule_preview',params:['id','revision','operation','field','value','rule_index']});
const addressExample = _('domain.com, =domain.com, *speedtest* или 192.168.1.0/24');
const geoipId = '@geoip';
const geoipFilter = '\x1fgeoip';
// Restore the simple syntax emitted by catalog/editor.rs without interpreting arbitrary regexes.
function addressPattern(field, value) {
    if (field === 'domain_keyword' && /^[a-z0-9]{1,251}$/.test(value)) return '*' + value + '*';
    if (field !== 'domain_regex' || !/^\\A(?:[a-z0-9-]|\\\.|\.\*)+\\z$/.test(value)) return;
    const mask = value.slice(2, -2).replaceAll('\\.', '.').replaceAll('.*', '*');
    if (mask.length <= 253 && mask.includes('*') && /[a-z0-9]/.test(mask) &&
        mask.split('.').every(label => label && !label.startsWith('-') && !label.endsWith('-')))
        return mask;
}

function addresses(rules, journal = []) {
    const lines = new Set();
    const prefixes = {domain:'=', domain_suffix:'', ip_cidr:'', domain_keyword:'keyword:', domain_regex:'regex:'};
    function visit(list) {
        for (const rule of list || []) {
            for (const [field, prefix] of Object.entries(prefixes)) {
                if (rule[field] == null) continue;
                for (const value of [rule[field]].flat()) {
                    if (field === 'ip_cidr') lines.add(display.ipText(value));
                    else lines.add(addressPattern(field, value) ?? prefix + value);
                }
            }
            visit(rule.rules);
        }
    }
    visit(rules);
    for (const address of journal) lines.add(address);
    return [...lines].join('\n');
}
function addressLabel(label){
    const value=label?.trim()||'';
    const ipv4=/^((?:\d{1,3}\.){3}\d{1,3})(?:\/\d{1,2})?$/.exec(value);
    if(ipv4 && ipv4[1].split('.').every(part=>Number(part)<=255))return value;
    if(value.includes(':') && /^[0-9a-f:]+(?:\/\d{1,3})?$/i.test(value))return value;
    return '';
}

function addressText(value) {
    let end = value.length;
    while (end && value[end - 1] === '\n') end--;
    return value.slice(0, end);
}

function addressArea(rows, initial = '', readonly = false) {
    const area = E('textarea', {rows, spellcheck:'false', ...(readonly ?
        {readonly:true, 'data-source-addresses':'true'} : {'data-edit':'true', 'data-user-addresses':'true', placeholder:addressExample})});
    area.value = initial;
    function keepLine(event) {
        const text = area.value;
        if (event?.isComposing || !text || text.endsWith('\n')) return;
        const {selectionStart, selectionEnd, selectionDirection, scrollTop} = area;
        area.setRangeText('\n', text.length, text.length, 'preserve');
        area.setSelectionRange(selectionStart, selectionEnd, selectionDirection);
        area.scrollTop = selectionEnd === text.length && document.activeElement === area ? area.scrollHeight : scrollTop;
    }
    keepLine();
    if (!readonly) {
        area.addEventListener('input', keepLine);
        area.addEventListener('compositionend', keepLine);
    }
    return area;
}

async function checkAddresses(id, revision, value, model) {
    const args = {id, revision, operation:'user_addresses', field:'mixed_with_journal', value:addressText(value), rule_index:-1};
    const result = jobs.checked(await preview(id, revision, args.operation, args.field, args.value, args.rule_index));
    const row = model.categories?.find(item => item.id === id);
    const core = model.core;
    const apply = core?.phase === 'active' && core.api_ready && core.capture_applied && !!(row?.tcp?.explicit || row?.udp?.explicit);
    return {args, policyRevision:result.policy_revision, apply};
}

function journalIP(value) {
    if (!addressLabel(value) || /^198\.(18|19)\./.test(value)) return;
    try {
        const host = new URL('http://' + (value.includes(':') ? '[' + value + ']' : value)).hostname;
        return host.replace(/^\[|\]$/g, '');
    } catch {}
}

function journalAddresses(row) {
    const choices = new Map();
    for (const raw of [row.host, row.destination_ip, ...(row.dns_names || []), ...(row.answers || [])]) {
        if (typeof raw !== 'string' || !raw || /[\s/]/.test(raw)) continue;
        const value = raw.toLowerCase().replace(/\.$/, '');
        if (addressLabel(value)) {
            const ip = journalIP(value);
            if (ip) choices.set(ip, ip);
        } else if (value.length <= 253 && value.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) {
            choices.set('=' + value, value);
        }
    }
    return choices;
}

function catalogGroups(model) {
    const blocked = new Set((model.methods || []).filter(method => method.module_disabled).map(method => method.id));
    const groups = display.group(model.categories).map(group => {
        const primary = display.primary(group);
        const address = primary.custom_rule && primary.collection ? '' : addressLabel(group.name) || addressLabel(group.label);
        const categoryId = address ? _('IP-адреса') : group.collection;
        const collection = display.collectionLabel(categoryId);
        const title = address ? _('IP-правило') : group.name || group.label;
        const routes = group.sources.flatMap(item => ['tcp','udp'].flatMap(protocol => {
            const route = item[protocol];
            return [route?.method, ...(route?.failover || [])].filter(id => id && id !== 'direct');
        }));
        return {...group, title, categoryId, address, moduleInactive:routes.length > 0 && routes.every(id => blocked.has(id)),
            index:[title, address, collection, group.label, group.collection, ...group.sources.map(item => item.id)].join(' ').toLowerCase()};
    });
    const collections = display.collections(groups, group => group.categoryId);
    const custom = collections.findIndex(([name]) => name === 'Custom');
    if (custom > 0) collections.unshift(...collections.splice(custom, 1));
    return {groups, collections};
}

function ruleEntry(group, current, click) {
    return E('li', {}, E('button', {type:'button', 'data-edit':'true', 'data-rule-pick':group.id,
        'data-module-inactive':String(group.moduleInactive), 'aria-current':String(current),
        title:group.moduleInactive ? _('Модуль маршрутизации выключен') : '', click},
        [icons.rule(display.primary(group)), E('span', {}, [E('strong', {}, group.title),
            group.address ? E('small', {}, group.address) : ''])]));
}

function ruleCategories(collections, terms, category, expanded, pick, busy) {
    const filtered = terms.length > 0 || !!category;
    const rows = [];
    for (const [name, items] of collections) {
        if (category && category !== name) continue;
        const matches = items.filter(group => terms.every(term => group.index.includes(term)));
        if (!matches.length) continue;
        const entries = E('ul', {class:'kedrtm-rule-entries'});
        const section = E('details', {class:'kedrtm-rule-collection', 'data-rule-category':name}, [
            E('summary', {}, display.collectionLabel(name)), entries]);
        function populate() {
            if (entries.childElementCount) return;
            entries.append(...matches.map(pick));
            if (busy()) entries.querySelectorAll('[data-edit]').forEach(control => {control.disabled = true;});
        }
        section.open = filtered || expanded.has(name);
        if (section.open) populate();
        section.addEventListener('toggle', () => {
            if (!section.isConnected) return;
            if (section.open) populate();
            if (filtered) return;
            if (section.open) expanded.add(name);
            else expanded.delete(name);
        });
        rows.push(E('li', {}, section));
    }
    return rows;
}

function sourceTitle(item) {
    return addressLabel(item.label || item.id) ? _('Локальный источник') : display.source(item);
}

function journalPins(groups) {
    const pins = new Map();
    for (const group of groups)
        for (const item of group.sources)
            for (const address of item.journal_addresses || [])
                pins.set(address, {group, item, address});
    return pins;
}

function journalOwner(pins, address) {
    if (pins.has(address) || !address.startsWith('=')) return pins.get(address);
    const labels = address.slice(1).split('.');
    for (let i = 0; i < labels.length; i++) {
        const match = pins.get(labels.slice(i).join('.'));
        if (match) return match;
    }
}

let currentPins = new Map();

function refreshJournal(pins) {
    currentPins = pins;
    document.querySelectorAll('.kedrtm-journal-rule').forEach(button => button.refreshRule?.());
}

function journalSource(group) {
    const primary = display.primary(group);
    const assigned = item => item.tcp?.explicit || item.udp?.explicit;
    return assigned(primary) ? primary : group.sources.find(assigned) || primary;
}

function chooseJournalRule(address, label, row, getEditor) {
    const domain = address.startsWith('=');
    const suffix = E('input', {type:'checkbox', change:update});
    suffix.checked = domain;
    const search = E('input', {type:'search', placeholder:_('Поиск правил'), 'aria-label':_('Поиск правил')});
    const results = E('ul', {class:'kedrtm-rule-results', 'data-journal-rule':'true', 'aria-label':_('Правила')});
    const summary = E('small', {class:'kedrtm-journal-current'}, _('Загружаем правила…'));
    const status = E('div', {role:'status'});
    const submit = E('button', {class:'btn cbi-button-action', type:'button', 'data-journal-save':'true',
        disabled:true, click:()=>save(false)}, _('Применить'));
    const reset = E('button', {class:'btn', type:'button', 'data-journal-clear':'true',
        hidden:true, click:()=>save(true)}, _('Сбросить выбор'));
    const cancel = E('button', {class:'btn', type:'button', 'data-journal-cancel':'true', click:ui.hideModal}, _('Отмена'));
    const expanded = new Set();
    let model, collections, pins, current, selected, saving = false;
    const value = () => domain && suffix.checked ? label : address;
    const open = () => submit.isConnected && document.body.classList.contains('modal-overlay-active');

    function update() {
        if (!pins) return;
        const pinned = pins.get(value());
        const source = selected && journalSource(selected);
        reset.hidden = !pinned;
        submit.disabled = !source || pinned?.item.id === source.id;
        status.textContent = !source ? '' : !source.tcp?.explicit && !source.udp?.explicit
            ? _('У правила нет назначенного прокси. Выбор начнёт действовать после настройки маршрута.')
            : _('Для новых соединений выбранное правило получит приоритет. Исходные списки сохранятся.');
    }

    function filter() {
        if (!collections || saving) return;
        const terms = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
        if (selected && !terms.every(term => selected.index.includes(term))) selected = null;
        const pick = group => ruleEntry(group, (selected || current) === group, event => {
            if (saving) return;
            results.querySelector('[aria-current=true]')?.setAttribute('aria-current', 'false');
            event.currentTarget.setAttribute('aria-current', 'true');
            expanded.add(group.categoryId);
            selected = group;
            update();
        });
        const rows = ruleCategories(collections, terms, '', expanded, pick, () => saving);
        results.replaceChildren(...rows);
        results.scrollTop = 0;
        update();
        if (!rows.length) status.textContent = _('Правила не найдены.');
    }

    function save(clear) {
        if (!open() || saving || !model || (clear ? reset.hidden : submit.disabled)) return;
        const key = value();
        const previous = pins.get(key)?.item;
        const target = clear ? previous : journalSource(selected);
        if ([previous, target].some(item => item && getEditor()?.hasAddressDraft?.(item.id))) {
            status.textContent = _('Сначала сохраните черновик этого правила в разделе «Правила».');
            return;
        }
        saving = true;
        const core = model.core;
        const apply = !!(core?.phase === 'active' && core.api_ready && core.capture_applied);
        ui.hideModal();
        jobs.observer({done(result) {
            if (!['applied','saved','unchanged'].includes(result.phase)) return;
            if (clear) pins.delete(key);
            else pins.set(key, {item:target, group:selected, address:key});
            refreshJournal(pins);
            const editor = getEditor();
            for (const id of new Set([previous?.id, target.id])) if (id) editor?.reloadRule?.(id);
        }}).start('rule_pin', {id:target.id, address:key, clear}, model.revision, apply);
    }

    search.addEventListener('input', filter);
    ui.showModal(_('Выбрать правило'), [
        E('div', {class:'kedrtm-journal-picker'}, [
            E('div', {class:'kedrtm-journal-target'}, [
                E('strong', {'data-journal-address':'true', dir:'ltr'}, label),
                domain ? E('label', {}, [suffix, _('Включая поддомены')]) : ''
            ]),
            summary, search, results, status
        ]),
        E('div', {class:'kedrtm-form-actions'}, [reset, cancel, submit])
    ]);
    inventory().then(jobs.checked).then(data => {
        if (!open()) return;
        model = data;
        const catalogs = catalogGroups(model);
        collections = catalogs.collections;
        pins = journalPins(catalogs.groups);
        refreshJournal(pins);
        const owner = pins.get(value()) || journalOwner(pins, address);
        const tags = new Set((row.collection_tags || []).map(tag => tag.replace(/^catalog-/, '')));
        current = owner?.group || catalogs.groups.find(group => group.sources.some(item => tags.has(item.id)));
        summary.textContent = owner
            ? _('Закреплено') + ' · ' + (owner.group.address || owner.group.title) + (owner.address === address ? '' : ' · ' + owner.address)
            : _('Текущее правило') + ' · ' + (current?.address || current?.title || _('Не задано'));
        selected = owner?.group;
        filter();
        if (window.matchMedia('(pointer: fine)').matches) search.focus({preventScroll:true});
    }).catch(error => {summary.textContent = error.message || String(error);});
}

function journalActions(getEditor) {
    const previous = currentPins;
    inventory().then(jobs.checked).then(data => {
        if (previous === currentPins) refreshJournal(journalPins(catalogGroups(data).groups));
    }).catch(() => {});
    return (cell, row) => {
        const choices = journalAddresses(row);
        if (!choices.size) return;
        const title = _('Выбрать правило');
        if (cell.tagName === 'DL') {
            const actions = E('dd', {class:'kedrtm-journal-targets'});
            for (const [address, label] of choices) {
                actions.append(E('button', {type:'button', click() {
                    cell.closest('dialog').close();
                    chooseJournalRule(address, label, row, getEditor);
                }}, label));
            }
            cell.append(E('dt', {}, title), actions);
            return;
        }
        const [first, firstLabel] = choices.entries().next().value;
        const ip = first.startsWith('=') && row.destination_ip ? journalIP(row.destination_ip) : null;
        let address = first, label = firstLabel;
        const text = E('span', {class:'kedrtm-journal-rule-name'});
        const button = E('button', {type:'button', class:'kedrtm-journal-rule', 'aria-haspopup':'dialog',
            click(event) { event.stopPropagation(); chooseJournalRule(address, label, row, getEditor); }}, text);
        button.refreshRule = () => {
            address = ip && currentPins.has(ip) && !journalOwner(currentPins, first) ? ip : first;
            const pin = journalOwner(currentPins, address);
            label = choices.get(address);
            const name = pin?.group.address || pin?.group.title || (row.collection_tags?.length ? row.collection : '');
            button.dataset.pinned = String(!!pin);
            button.dataset.empty = String(!name);
            text.textContent = name || title;
            const tooltip = [title, label, name, pin ? _('Закреплено в журнале') : ''].filter(Boolean).join(' · ');
            button.title = tooltip;
            button.setAttribute('aria-label', tooltip);
        };
        button.refreshRule();
        cell.replaceChildren(button);
    };
}

return baseclass.extend({
    geoipId,
    journalActions,
    load:function(){return inventory().then(jobs.checked);},
    render:function(data,{rule,onRuleChange,onSaveProgress}={}){
        const root=E('div',{class:'kedrtm-catalog-own'});
        const search=E('input',{type:'search','data-edit':'true',placeholder:_('Поиск правил'),'aria-label':_('Поиск правил')}),
            category=E('select',{'data-edit':'true','aria-label':_('Категория')}),
            results=E('ul',{class:'kedrtm-rule-results','aria-label':_('Правила')}),
            sources=E('select',{'data-edit':'true','data-catalog-source':'true','aria-label':_('Источник правила')}),
            heading=E('div',{class:'kedrtm-rule-editor-title'}), content=E('div',{class:'kedrtm-rule-editor-content'}),
            operation=E('div',{class:'kedrtm-rule-operation'});
        const editor=E('section',{class:'kedrtm-rule-editor',tabindex:'0','aria-label':_('Редактор правил')});
        const syncInfo=E('p',{'data-sync-status':'true',role:'status'},_('Проверяем расписание обновлений…'));
        const syncLabel=_('Обновить все правила');
        const syncButton=E('button',{class:'btn kedrtm-method-icon',type:'button','data-sync-refresh':'true',
            'aria-label':syncLabel,title:syncLabel,click:()=>{
                if (!busy() && !previewing && model.revision)
                    observer.start('rule_refresh_all',{},model.revision,active());
            }},proxyCard.symbol('refresh'));
        const progressStatus=E('span',{role:'status'});
        const progressNode=E('div',{class:'kedrtm-routing-progress',hidden:true},[progressStatus,
            E('progress',{'aria-label':syncLabel})]);
        const inlineProgress={node:progressNode,status:progressStatus};
        root.tabActions=E('div',{class:'kedrtm-rules-toolbar kedrtm-rules-actions'},[progressNode,syncButton]);
        let syncSnapshot=null,syncRequest=0;
        function showSync(){
                syncInfo.hidden=isCustomRule();
                const value=syncSnapshot;
                if(syncInfo.hidden||!value)return;
                const messages={not_started:_('Служба автообновления ещё не запускалась.'),
                    updated:_('Последнее автообновление применено.'),idle:_('Автообновление работает по расписанию.'),
                    inactive:_('Автообновление ожидает включения маршрутизации.'),
                    waiting_for_active_owner:_('Автообновление ожидает включения маршрутизации.'),
                    waiting_for_working_slots:_('Автообновление ещё не включено для текущей конфигурации.'),
                    waiting_for_storage:_('Обновление отложено: недостаточно свободного места.'),
                    waiting_for_memory:_('Обновление отложено: роутеру сейчас не хватает свободной памяти.'),
                    pending:_('Обновление не завершено. Повторим позже.'),recovered:_('Прерванное обновление восстановлено.')};
                const row=(value.catalogs||[]).find(item=>item.id===selected()),parts=[value.publication_pending
                    ?_('Идёт применение или восстановление обновления.'):messages[value.worker_phase]||messages.pending];
                if(value.history_cleanup_deferred)parts.push(_('Очистка истории отложена: не удалось проверить ссылки на старые версии.'));
                if(row && row.last_success)parts.push(_('Источник проверен:')+' '+new Date(row.last_success*1000).toLocaleString());
                if(row && row.phase==='failed')parts.push(row.failure==='storage'
                    ?_('Не хватает свободного места для обновления. Действующие правила сохранены.'):row.failure==='overlay'
                    ?_('Источник изменился: проверьте сохранённые правки.'):_('Источник пока недоступен. Повторим проверку.'));
                if(row && row.prepared)parts.push(_('Обновление подготовлено и ожидает применения.'));
                if(value.retrying && value.next_retry)parts.push(_('Следующая попытка:')+' '+new Date(value.next_retry*1000).toLocaleString());
                syncInfo.textContent=parts.join(' ');
        }
        async function refreshSync(){
            const request=++syncRequest;
            try{
                const value=jobs.checked(await syncStatus());
                if(request!==syncRequest)return;
                syncSnapshot=value;
                showSync();
            }catch{
                if(request===syncRequest)syncInfo.textContent=_('Не удалось прочитать расписание обновлений.');
            }
        }
        const expanded=new Set();
        const catalogReads=new Set();
        const addressDrafts=new Map();
        let current=null, model=data, wanted=null, loading=0, resumed=false, groups=[], collections=[], chosen=null;
        let previewing=false, geoipSelected=false, geoipView, geoipBusy=false, refreshRequest=0;
        const ruleView=E('div',{},[E('div',{class:'kedrtm-rule-editor-header'},[heading,sources]),syncInfo,operation,content]);
        editor.append(ruleView);
        function selected(){return sources.value;}
        function selectedItem(){return chosen?.sources.find(item=>item.id===selected());}
        function isCustomRule(){return selectedItem()?.custom_rule===true;}
        function selection(){return geoipSelected?geoipId:selected();}
        function active(){return model.core && model.core.phase==='active' && model.core.api_ready && model.core.capture_applied;}
        function fail(error){operation.replaceChildren(E('p',{class:'alert-message error'},String(error.message||error)));}
        function busy(){return geoipBusy || observer.busy();}
        function lockEditors(){
            const disabled=busy();
            root.querySelectorAll('[data-edit]').forEach(control=>{control.disabled=disabled;});
            syncButton.disabled=disabled || previewing || !model.revision;
        }
        const observer=jobs.observer({
            lock:lockEditors,
            inlineProgress(action){if(action==='rule_refresh_all')return inlineProgress;},
            async done(result, progress){
                resumed=true;
                if(result.reason==='duplicate_rule_name'){
                    wanted=null;
                    return _('Правило с таким названием уже существует.');
                }
                if(result.phase==='ready'){await openCached({fresh:true});return;}
                if(['applied','saved','unchanged','rolled_back'].includes(result.phase)){
                    if(result.action==='rule_edit' && result.phase!=='rolled_back')addressDrafts.delete(selected());
                    progress.update(_('Обновляем список правил…'));
                    const ident=wanted||selected();
                    const detail=ident?read(ident).catch(()=>null):null;
                    await inventory().then(jobs.checked).then(fresh=>{
                        const previous=selected(),target=wanted||previous,created=!!wanted;
                        model=fresh;choices(target);wanted=null;
                        if(result.action==='rule_edit')refreshJournal(journalPins(groups));
                        if(selected()!==previous){
                            editor.scrollTop=0;
                            onRuleChange?.(root,!(created&&selected()===target));
                        }
                        const cached=selected()===ident&&detail
                            ? detail.then(reply=>reply?.policy_revision===fresh.revision?reply:null)
                            : null;
                        return openCached({detail:cached,fresh:true});
                    });
                    if(result.action==='rule_refresh_all'){
                        const failed=result.catalog_refresh?.failed?.length||0;
                        const count=result.phase==='rolled_back'?0:(result.catalog_refresh?.updated||0);
                        operation.textContent=_('Обновлено списков')+' '+count+(failed?' · '+_('Недоступно источников')+' '+failed:'');
                        refreshSync();
                    }
                }
            }
        });
        function choices(value,reveal=!!wanted){
            const hasGeoip=Array.isArray(model.geoip_countries);
            geoipSelected=hasGeoip && value===geoipId;
            if(geoipSelected)value=selected();
            ({groups, collections} = catalogGroups(model));
            const previous=category.value;
            category.replaceChildren(E('option',{value:''},_('Все категории')),
                ...collections.map(([name])=>E('option',{value:name},display.collectionLabel(name))),
                ...(hasGeoip?[E('option',{value:geoipFilter},'GeoIP')]:[]));
            if((previous===geoipFilter && hasGeoip)||collections.some(([name])=>name===previous))category.value=previous;
            const oldChoice=chosen?.id;
            chosen=groups.find(item=>item.id===value || item.sources.some(source=>source.id===value));
            if(!chosen && ['list_valorant_game','catalog_valorant_voice'].includes(value))
                chosen=groups.find(item=>item.id==='catalog_riot');
            chosen=chosen||collections[0]?.[1][0];
            if(chosen && (reveal || chosen.id!==oldChoice))expanded.add(chosen.categoryId);
            if(reveal){
                search.value='';
                const target=geoipSelected?geoipFilter:chosen?.categoryId;
                if(category.value && category.value!==target)category.value=target||'';
            }
            sourceChoices(value);
            drawResults();
            if(reveal)revealSelection();
        }
        function revealSelection(){
            const item=results.querySelector('[aria-current=true]');
            if(!item)return;
            const row=item.getBoundingClientRect();
            const desktop=window.matchMedia('(width > 760px)').matches;
            const scroller=desktop?results.parentElement:results;
            if(!scroller)return;
            const list=scroller.getBoundingClientRect();
            const top=desktop?filters.getBoundingClientRect().bottom:list.top;
            if(row.top<top)scroller.scrollTop+=row.top-top;
            else if(row.bottom>list.bottom)scroller.scrollTop+=row.bottom-list.bottom;
        }
        function sourceChoices(value){
            const items=chosen?.sources||[];
            sources.replaceChildren(...items.map(item=>E('option',{value:item.id},
                sourceTitle(item))));
            if(items.some(item=>item.id===value))sources.value=value;
            else if(items.some(item=>item.id===chosen.id))sources.value=chosen.id;
            sources.hidden=items.length<2;
            drawHeading();
            showSync();
        }
        function drawHeading(){
            if(!chosen){heading.replaceChildren();return;}
            editIcon.replaceChildren(icons.rule(isCustomRule()?selectedItem():display.primary(chosen)));
            heading.replaceChildren(editIcon,E('div',{},[
                E('h3',{},chosen.title),E('small',{},chosen.address||display.collectionLabel(chosen.categoryId))]));
            if(isCustomRule())heading.append(editDetails);
        }
        function drawResults(){
            const terms=search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
            const pick=group=>ruleEntry(group,!geoipSelected && chosen===group,event=>{
                if(busy() || (!geoipSelected && chosen===group))return;
                results.querySelector('[aria-current=true]')?.setAttribute('aria-current','false');
                event.currentTarget.setAttribute('aria-current','true');
                geoipSelected=false;
                chosen=group;
                expanded.add(group.categoryId);
                operation.replaceChildren();
                sourceChoices();onRuleChange?.(root);openCached();
                editor.scrollTop=0;
                revealEditor();
            });
            const rows=ruleCategories(collections,terms,category.value,expanded,pick,busy);
            if(Array.isArray(model.geoip_countries) && (!category.value || category.value===geoipFilter) &&
                terms.every(term=>('geoip '+_('Страна или территория').toLowerCase()).includes(term)))
                rows.push(E('li',{},E('button',{type:'button','data-edit':'true','data-rule-category':geoipId,
                    'aria-current':String(geoipSelected),click:selectGeoip},'GeoIP')));
            results.replaceChildren(...(rows.length?rows:[E('li',{class:'kedrtm-rule-placeholder'},_('Правила не найдены'))]));
        }
        function revealEditor(){
            const pane=editor.getBoundingClientRect();
            if(pane.bottom<0 || pane.top>window.innerHeight)editor.scrollIntoView({block:'start'});
        }
        function selectGeoip(){
            if(busy() || geoipSelected)return;
            geoipSelected=true;
            if(category.value===geoipFilter)search.value='';
            drawResults();
            onRuleChange?.(root);
            openCached();
            editor.scrollTop=0;
            revealEditor();
        }
        async function readDetail(ident,sequence,detail,fresh){
            const revision=model.revision;
            while(sequence===loading){
                if(!fresh){
                    const existing=[...catalogReads].find(item=>item.ident===ident&&item.revision===revision);
                    if(existing)return existing.promise;
                }
                // Allow the selected rule to overtake one slow read while bounding work on the router.
                if(catalogReads.size<2){
                    const request={ident,revision,promise:Promise.resolve(detail).then(reply=>reply??read(ident))};
                    catalogReads.add(request);
                    try{return await request.promise;}finally{catalogReads.delete(request);}
                }
                await Promise.race([...catalogReads].map(item=>item.promise.catch(()=>null)));
            }
            return null;
        }
        function openCached({detail=null,fresh=false}={}){
            const sequence=++loading,ident=selected();current=null;
            syncButton.hidden=geoipSelected;
            ruleView.hidden=geoipSelected;
            if(geoipView)geoipView.hidden=!geoipSelected;
            if(geoipSelected){
                if(!geoipView){
                    geoipView=geoip.render(model,{
                        onSaveProgress(value){
                            if(geoipBusy===value)return;
                            geoipBusy=value;
                            lockEditors();
                            onSaveProgress?.(value);
                        },
                        onSnapshot(snapshot){model=snapshot;}
                    });
                    editor.append(geoipView);
                }else geoipView.refresh(model);
                return Promise.resolve();
            }
            if(!ident){content.replaceChildren(E('p',{class:'kedrtm-rule-placeholder'},_('Правил ещё нет. Создайте первое правило.')));return Promise.resolve();}
            content.replaceChildren(E('p',{class:'kedrtm-rule-placeholder',role:'status'},_('Открываем список…')),
                E('progress',{'aria-label':_('Загрузка содержимого правила')}));
            return readDetail(ident,sequence,detail,fresh).then(async reply=>{
                if(sequence!==loading || selected()!==ident)return;
                if(reply?.source_missing){
                    content.replaceChildren(E('p',{class:'kedrtm-rule-placeholder'},_('Источник ещё не загружен.')),
                        E('button',{class:'btn cbi-button-action',type:'button','data-edit':'true',click:load},_('Загрузить источник')));
                    if(busy())lockEditors();
                    return;
                }
                const value=jobs.checked(reply);
                if(value.policy_revision!==model.revision){
                    const fresh=jobs.checked(await inventory());
                    if(sequence!==loading)return;
                    model=fresh;choices(ident);
                    if(selected()!==ident){onRuleChange?.(root,true);openCached();return;}
                    if(fresh.revision!==value.policy_revision)throw Error(_('Политика изменилась. Повторите открытие правила.'));
                }
                current=value;
                const fields=[];
                if(!isCustomRule()){
                    const remote=addressArea(8, addresses((value.source_ruleset || value.ruleset)?.rules), true);
                    fields.push(E('label',{class:'kedrtm-rule-address-field'},[_('Адреса источника'),remote]));
                }
                const saved=addresses(value.user_rules, value.journal_addresses);
                const additions=addressArea(7, addressDrafts.get(ident)??saved);
                const save=E('button',{class:'btn cbi-button-action',type:'button','data-edit':'true',
                    'data-save-addresses':'true',click:()=>saveAddresses(additions.value)},_('Сохранить адреса'));
                additions.addEventListener('input',()=>{
                    if(addressText(additions.value)===saved)addressDrafts.delete(ident);
                    else addressDrafts.set(ident,additions.value);
                });
                content.replaceChildren(...fields,E('label',{class:'kedrtm-rule-address-field'},[_('Мои адреса'),additions]),save);
                if(busy())lockEditors();
            }).catch(error=>{
                if(sequence!==loading)return;
                content.replaceChildren(E('p',{class:'kedrtm-rule-placeholder'},_('Не удалось открыть правило.')),
                    E('button',{class:'btn',type:'button','data-edit':'true',click:()=>openCached()},_('Повторить')));
                fail(error);
            });
        }
        function load(){
            const ident=selected();
            if(ident&&!busy())return observer.start('rule_fetch',{id:ident},model.revision,false);
        }
        async function saveAddresses(value){
            if (!current || busy() || previewing) return;
            const opened=current, id=selected(), revision=opened.revision;
            previewing=true;
            syncButton.disabled=true;
            content.setAttribute('aria-busy','true');
            const progress=E('progress',{'aria-label':_('Проверка адресов')});
            operation.replaceChildren(progress);
            try {
                const {args,policyRevision,apply}=await checkAddresses(id,revision,value,model);
                if(current!==opened || busy())return;
                observer.start('rule_edit',args,policyRevision,apply);
            } catch(error) {if(current===opened)fail(error);}
            finally {
                progress.remove();
                previewing=false;
                content.removeAttribute('aria-busy');
                syncButton.disabled=busy() || !model.revision;
            }
        }
        function create(){ruleDialog();}
        function ruleDialog(item){
            if(busy()||previewing)return;
            const originalName=item ? (item.collection ? item.label : chosen.name) || item.id : '';
            const originalCategory=item ? item.collection || chosen.collection : 'Custom';
            const options=new Map(['Custom',...groups.map(group=>group.collection),originalCategory]
                .map(value=>[display.collectionLabel(value),value]));
            const name=E('input',{type:'text',maxlength:119,value:originalName,placeholder:_('Название правила')}),
                collection=E('input',{type:'text',maxlength:64,value:display.collectionLabel(originalCategory),
                    placeholder:_('Выберите или введите категорию'),list:'kedrtm-rule-collections'}),
                suggestions=E('datalist',{id:'kedrtm-rule-collections'},
                    [...options.keys()].sort().map(value=>E('option',{value}))),
                area=item?null:addressArea(10);
            const feedback=E('p', {class:'alert-message warning',role:'status'});
            const icon=icons.picker({
                initial:item?()=>icons.rule(item):undefined,
                fallback:item?()=>icons.rule({...item,icon_sha256:null}):undefined,
                canReset:!!item?.icon_sha256,onChange:updateSubmit
            });
            const progress=E('progress', {'aria-label':item?_('Сохранение правила'):_('Подготавливаем каталог правил'),hidden:true});
            let dismissed=false;
            const cancel=E('button',{class:'btn',type:'button',click:()=>{
                dismissed=true;
                ui.hideModal();
            }},_('Отмена'));
            function categoryValue(){
                const text=collection.value.trim();
                return options.get(text)||text||'Custom';
            }
            function updateSubmit(){
                feedback.hidden=true;
                const unchanged=name.value.trim()===originalName && categoryValue()===originalCategory && icon.data===undefined;
                submit.disabled=!progress.hidden || !icon.ready || (!!item && (!name.value.trim() || unchanged));
            }
            function preparing(value){
                name.disabled=collection.disabled=value;
                if(area)area.disabled=value;
                if(item)cancel.disabled=value;
                icon.node.inert=value;
                progress.hidden=!value;
                updateSubmit();
            }
            const open=()=>!dismissed&&name.isConnected&&document.body.classList.contains('modal-overlay-active');
            async function saveExisting(){
                preparing(true);
                try {
                    const reply=jobs.checked(await saveDetails(item.id,item.details_revision,name.value.trim(),categoryValue(),icon.data));
                    if(!reply.saved||reply.rule?.id!==item.id)throw Error(_('Не удалось сохранить правило.'));
                    refreshRequest++;
                    const row=model.categories.find(row=>row.id===item.id);
                    if(row){
                        delete row.icon_sha256;
                        Object.assign(row,reply.rule);
                        choices(selection(),selected()===item.id&&!geoipSelected);
                    }
                    if(open())ui.hideModal();
                } catch(error) {
                    if(!open())return;
                    preparing(false);
                    feedback.textContent=error.code==='duplicate_rule_name'?_('Правило с таким названием уже существует.'):error.message;
                    feedback.hidden=false;
                    if(error.code==='policy_changed')root.refresh();
                }
            }
            const submit=E('button',{type:'button',class:'btn cbi-button-action',click:()=>{
                if(busy()||submit.disabled||!open())return;
                if(!name.value.trim()){name.focus();return;}
                const others=item?groups.filter(group=>!group.sources.some(source=>source.id===item.id)):groups;
                if(name.value.trim()!==originalName && display.matchingName(others,name.value)){
                    feedback.textContent=_('Правило с таким названием уже существует.');
                    feedback.hidden=false;
                    name.focus();
                    return;
                }
                if(item)return saveExisting();
                const id='list_'+Date.now().toString(16)+'_'+Math.floor(Math.random()*0xffffff).toString(16);
                const args={id,label:name.value.trim(),collection:categoryValue(),
                    field:'mixed',text:addressText(area.value)};
                if(icon.data)args.icon=icon.data;
                feedback.hidden=true;
                preparing(true);
                const ready=model.revision?Promise.resolve({revision:model.revision}):initialize().then(jobs.checked);
                ready.then(value=>{
                    if(!open())return;
                    if(busy())throw new Error(_('Дождитесь завершения текущей операции.'));
                    model.revision=value.revision;
                    wanted=id;
                    ui.hideModal();
                    observer.start('rule_create',args,model.revision,false);
                }).catch(error=>{
                    if(wanted===id&&root.isConnected){fail(error);return;}
                    if(!open())return;
                    preparing(false);
                    feedback.textContent=String(error.message||error);
                    feedback.hidden=false;
                });
            }},item?_('Сохранить'):_('Добавить'));
            updateSubmit();
            name.addEventListener('input',updateSubmit);
            collection.addEventListener('input',updateSubmit);
            ui.showModal(item?_('Изменить правило'):_('Добавить правило'),[E('label',{class:'kedrtm-field'},[_('Название'),name]),
                E('label',{class:'kedrtm-field'},[_('Категория'),collection]),suggestions,
                icon.node,
                ...(area?[E('label',{class:'kedrtm-field'},[_('Адреса'),area])]:[]),progress,feedback,
                E('div',{class:'right kedrtm-form-actions'},[cancel,submit])]);
        }
        const editDetails=E('button',{class:'btn',type:'button','data-edit':'true','data-rule-edit':'true',
            'aria-label':_('Изменить правило'),click:()=>{if(isCustomRule())ruleDialog(selectedItem());}},_('Изменить'));
        const iconLabel=_('Изменить иконку');
        const editIcon=E('button',{class:'btn kedrtm-rule-icon-button',type:'button','data-edit':'true','data-rule-icon':'true',
            title:iconLabel,'aria-label':iconLabel,click:()=>{
            if(!chosen||busy())return;
            if(isCustomRule())return ruleDialog(selectedItem());
            const item=display.primary(chosen);
            icons.edit('rule',item,sha=>{
                if(sha)item.icon_sha256=sha;
                else delete item.icon_sha256;
                drawHeading();
                drawResults();
            });
        }});
        choices(rule);
        search.addEventListener('input',drawResults);
        category.addEventListener('change',()=>{
            if(category.value===geoipFilter && !geoipSelected)selectGeoip();
            else drawResults();
        });
        sources.addEventListener('change',()=>{onRuleChange?.(root);operation.replaceChildren();drawHeading();showSync();openCached();});
        const addLabel=_('Добавить правило');
        const addRule=E('button',{class:'btn cbi-button-action',type:'button','data-edit':'true',
            title:addLabel,'aria-label':addLabel,click:create},_('Добавить'));
        const filters=E('div',{class:'kedrtm-rule-filters'},[search,category,addRule]);
        const workspace=E('div',{class:'kedrtm-rules-workspace'},[
            E('aside',{class:'kedrtm-rules-nav',tabindex:'0','aria-label':_('Каталог правил')},[filters,results]),editor]);
        root.append(E('div',{class:'kedrtm-rules-header'},E('h2',{},_('Правила'))),workspace);
        let measured=false;
        new ResizeObserver(()=>{
            const layout=workspace.getClientRects()[0];
            if(!layout)return;
            const top=layout.top+(document.scrollingElement?.scrollTop||0);
            workspace.style.setProperty('--k-rules-top',Math.max(0,Math.ceil(top))+'px');
            if(!measured){measured=true;revealSelection();}
        }).observe(root);
        root.refresh=()=>{
            refreshSync();
            const request=++refreshRequest;
            inventory().then(jobs.checked).then(fresh=>{
                if(!root.isConnected||busy()||request!==refreshRequest)return;
                model=fresh;
                syncButton.disabled=busy() || !model.revision;
                choices(selection());
                if(geoipSelected)geoipView?.refresh(model);
            }).catch(()=>{});
        };
        root.hasAddressDraft=id=>addressDrafts.has(id);
        root.reloadRule=id=>{
            if(selection()===id && !busy() && !addressDrafts.has(id))openCached({fresh:true});
        };
        root.selectedRule=selection;
        root.selectRule=value=>{
            const previous=selection();
            if((value||'')===previous)return;
            choices(value,true);
            if(selection()===previous)return;
            editor.scrollTop=0;
            operation.replaceChildren();openCached();
        };
        root.openCreate=create;
        syncButton.disabled=!model.revision;
        refreshSync();
        observer.resume().then(()=>{if(!resumed && !busy())openCached();});return root;
    }
});
