'use strict';
'require baseclass';
return baseclass.extend({start:function(root,transport,controls,decorateRule){
'use strict';
const $ = id => root.querySelector('#'+id) || controls?.querySelector('#'+id);
const state = {tab:'connections',sort:'first_seen',order:'desc',offset:0,total:0,paused:false,timer:null,controller:null,rows:[]};
const fields = ['search','device','route','collection','protocol','connection_state','since','limit'];
const saved = JSON.parse(localStorage.getItem('router-panel-filters') || 'null');
if(saved){if(['tcp_reset','handshake_timeout','no_response','empty_response'].includes(saved.connection_state)||saved.scope==='failed')saved.connection_state='failed';else if(!saved.connection_state&&['active','closed'].includes(saved.scope))saved.connection_state=saved.scope;}
if (saved) for (const id of ['search','protocol','connection_state','since','limit']) if (saved[id] !== undefined) $(id).value = saved[id];
// Migrate old journal filters when multiple Zapret sources share a rule.
if(saved?.collection){
 const service=/^(?:catalog-|Community \/ |Streaming \/ |Messaging \/ )?(youtube|discord)(?:_zapret_(?:local|user)_domains_ruleset)?$/i.exec(saved.collection)?.[1];
 if(service)saved.collection=service.toLowerCase()==='youtube'?'YouTube':'Discord';
}
if(saved?.collection){const select=$('collection');if(![...select.options].some(option=>option.value===saved.collection))select.append(new Option(saved.collection,saved.collection));select.value=saved.collection;select.dataset.initialized='1';}
const connectionColumns = [['first_seen','Время'],['device','Устройство'],['host','Адрес назначения'],['route','Прокси'],['collection','Правило'],['network','Протокол'],['state','Состояние'],['download','↓ Получено'],['upload','↑ Отправлено'],['download_rate','↓ Скорость'],['last_seen','Замечено']];
const editable = typeof decorateRule==='function';
if(editable && $('journal-tip'))$('journal-tip').textContent='Нажмите на правило, чтобы изменить маршрут для адреса';
const dnsColumns = [['time','Время'],['device','Устройство'],['host','Домен'],...(editable?[[null,'Правило']]:[]),['qtype','Тип'],['resolver','DNS-сервер'],['status','Ответ'],['latency','Задержка']];
function element(tag, cls, text) { const el=document.createElement(tag); if(cls)el.className=cls; if(text!==undefined)el.textContent=text; return el; }
function bytes(n=0) { const units=['Б','КБ','МБ','ГБ','ТБ']; let i=0; while(n>=1024&&i<4){n/=1024;i++;}return `${n.toLocaleString('ru-RU',{maximumFractionDigits:i?1:0})} ${units[i]}`; }
function traffic(row,direction){return row.counters_known===false?'—':bytes(row[direction]);}
function clock(t) {return new Date(t*1000).toLocaleTimeString('ru-RU',{hour12:false});}
function ago(t,now=Date.now()/1000) {const age=Math.max(0,now-t);return age<3?'сейчас':age<60?`${Math.floor(age)} с назад`:age<3600?`${Math.floor(age/60)} мин назад`:`${Math.floor(age/3600)} ч назад`;}
function fake(ip=''){return ip.startsWith('198.18.')||ip.startsWith('198.19.');}
function two(primary,secondary,mono=false){const node=element('div');node.append(element('span','primary'+(mono?' mono':''),primary));if(secondary)node.append(element('span','secondary',secondary));return node;}
// The journal replaces rows on each poll. Keep a common clock so identical
// labels continue scrolling through the refresh without jumping back to zero.
const scrollEpoch = performance.now();
const lineObserver = new ResizeObserver(entries => {
 const changes = entries.map(({target, contentRect}) => {
  const track = target.firstElementChild;
  return [track, Math.ceil(track.getBoundingClientRect().width - contentRect.width)];
 });
 const delay = (scrollEpoch - performance.now()) + 'ms';
 for (const [track, distance] of changes) {
  track.classList.toggle('scrolling', distance > 0);
  if (distance <= 0) {
   track.style.animationDelay = '';
   continue;
  }
  track.style.setProperty('--shift', -distance + 'px');
  track.style.animationDuration = (1.8 + distance / 32) + 's';
  track.style.animationDelay ||= delay;
 }
});
function scrollingLine(text, cls='') {
 const line = element('span', 'scroll-line ' + cls);
 line.append(element('span', 'scroll-text', text));
 if (text) line.title = text;
 lineObserver.observe(line);
 return line;
}
function addressCell(label, detail, mono=true) {
 const cell = element('div');
 cell.append(scrollingLine(label, mono ? 'primary mono' : 'primary'));
 if (detail) cell.append(scrollingLine(detail, 'secondary'));
 return cell;
}
function connectionState(row) {
 const label = row.failed ? row.failure_reason : row.active ? 'Активно' : 'Завершено';
 const node = element('span', 'state' + (row.failed ? ' failed' : row.active ? '' : ' closed'));
 node.append(scrollingLine(label));
 node.title = row.failed ? 'Наблюдаемый признак: ' + label + '. Не доказывает сбой приложения.' : row.state;
 return node;
}
function proxyCell(row){
 if(!row.route || editable && row.kind==='unknown'){
  const empty=element('span','muted','—');
  empty.title='Нет данных о прокси для этого соединения';
  return empty;
 }
 const route=element('div','journal-proxy');
 route.append(element('span','badge '+row.kind,row.route));
 if(row.interface)route.append(element('span','secondary',row.interface));
 return route;
}
function collectionCell(row){
 const node=two(row.collection||'—',row.collection_candidates?.length?'Есть неоднозначность':'');
 node.classList.add('collection-cell');
 node.title=row.collection_candidates?.length?'Возможны также: '+row.collection_candidates.join(', '):row.collection||'Без правила';
 return node;
}
// A customizable select normally changes width with its current value.
// The hidden lines in its button reserve room for the widest option.
function fitSelect(select) {
 if (!CSS.supports('appearance:base-select') || !window.HTMLSelectedContentElement) return;
 const button = element('button', 'select-value');
 button.type = 'button';
 button.dataset.labels = Array.from(select.options, opt => opt.label).join('\n');
 button.append(element('selectedcontent'));
 select.prepend(button);
}
for (const select of root.querySelectorAll('select')) fitSelect(select);

function updateOptions(id, choices) {
 const select = $(id);
 // Rebuilding an open list would reset the highlighted option on every poll.
 if (CSS.supports('selector(select:open)') && select.matches(':open')) return;
 const old = select.dataset.initialized ? select.value : (saved?.[id] || '');
 if (choices.length !== select.options.length || choices.some(([value, label], i) =>
     select.options[i].value !== value || select.options[i].label !== label)) {
  select.replaceChildren(...choices.map(([value, label]) => new Option(label, value)));
  fitSelect(select);
 }
 if (choices.some(([value]) => value === old)) select.value = old;
 select.dataset.initialized = '1';
}
function options(id, values, title) {
 updateOptions(id, [['', title], ...values.map(value => [value, value])]);
}
function collectionOptions(values=[]) {
 updateOptions('collection', [
  ['', 'Все правила'], ['__defined__', 'С правилом'], ['__undefined__', 'Без правила'],
  ...values.map(value => [value, value])
 ]);
}
function parameters(exporting=false) {return new URLSearchParams({q:$('search').value,device:$('device').value,route:state.tab==='dns'?'':$('route').value,protocol:state.tab==='dns'?'':$('protocol').value,scope:'all',collection:state.tab==='dns'?'':$('collection').value,connection_state:state.tab==='dns'?'':$('connection_state').value,since:$('since').value,limit:exporting?'6000':$('limit').value,offset:exporting?'0':String(state.offset),sort:state.sort,order:state.order,...(exporting?{export:'csv'}:{})});}
function headers(){const tr=element('tr');for(const [key,label] of state.tab==='dns'?dnsColumns:connectionColumns){const th=element('th');th.scope='col';if(!key){th.textContent=label;tr.append(th);continue;}const button=element('button','',label);if(state.sort===key){button.append(element('span','sort-arrow',state.order==='desc'?'↓':'↑'));th.setAttribute('aria-sort',state.order==='desc'?'descending':'ascending');}button.addEventListener('click',()=>{state.order=state.sort===key&&state.order==='desc'?'asc':'desc';state.sort=key;state.offset=0;headers();load();});th.append(button);tr.append(th);}$('thead').replaceChildren(tr);}
function openDialog(title,body){$('dialog-title').textContent=title;$('dialog-body').replaceChildren(body);$('details').showModal();}
function details(row){const dl=element('dl');let pairs;
 if(state.tab==='dns')pairs=[['Время',new Date(row.time*1000).toLocaleString('ru-RU')],['Устройство',`${row.device} · ${row.source_ip}`],['Домен',row.host],['Тип',row.qtype],['DNS-сервер',row.resolver],['Статус',row.status],['Ответы',row.answers.join('\n')||'Нет адресов в ответе'],['Задержка',row.latency===null?'—':`${row.latency} мс`]];
 else pairs=[['Устройство',row.device],['Источник',`${row.source_ip}:${row.source_port}`],['Домен',row.host||'Не определён'],['Источник домена',row.host_source||'—'],[fake(row.destination_ip)?'Адрес FakeIP':'Адрес назначения',`${row.destination_ip||'Доменное соединение'}:${row.destination_port}`],['Прокси',row.route||'—'],['Интерфейс',row.interface||'—'],['Протокол',row.network.toUpperCase()],['Состояние',row.state],['Начало',new Date(row.first_seen*1000).toLocaleString('ru-RU')],['Источник времени',['kedrtm','previous_core'].includes(row.time_source)?'Время открытия из журнала ядра':'Первое наблюдение в таблице ядра'],['Последнее наблюдение',new Date(row.last_seen*1000).toLocaleString('ru-RU')],['Продолжительность',`${Math.floor(row.last_seen-row.first_seen)} с`],['Получено / отправлено',`${traffic(row,'download')} / ${traffic(row,'upload')}`],['Источник счётчиков',['kedrtm','previous_core'].includes(row.origin)?'ядро KedrTM · полезные данные':'conntrack · сетевые байты'],['Связанные DNS-имена',(row.dns_names||[]).join('\n')||'Не наблюдались']];
 if(state.tab!=='dns')pairs.push(['Правило',row.collection||'Без правила'],['Возможные правила',(row.collection_candidates||[]).join('\n')||'Нет'],['Источник правила',row.collection_status==='api'?'Решение ядра KedrTM':'Сопоставление с локальными правилами'],['Признак сбоя',row.failure_reason||'Не обнаружен'],['Оценка','RST означает сброс TCP, но бывает и при штатном закрытии. Нет входящих данных — не HTTP-статус и не доказательство сбоя приложения.'],['Сбор коротких соединений',row.origin==='packet'?'TCP-флаги: объём трафика между опросами неизвестен':'Снимки API / conntrack']);
 for(const [name,value] of pairs)dl.append(element('dt','',name),element('dd','mono',value));
 if(editable)decorateRule(dl,row);
 openDialog(row.host||row.device,dl);
}
function renderRows(rows,now){
 lineObserver.disconnect();
 const fragment=document.createDocumentFragment();if(!rows.length){const tr=element('tr'),td=element('td','empty',state.tab==='dns'?'Запросов по этим фильтрам пока нет. DNS-кэш устройства может ещё действовать.':'Соединений по этим фильтрам нет. Попробуйте сбросить поиск или включить завершённые.');td.colSpan=state.tab==='dns'?dnsColumns.length:connectionColumns.length;tr.append(td);fragment.append(tr);}
 for(const row of rows){const tr=element('tr');tr.tabIndex=0;tr.setAttribute('aria-label',`${row.device}: ${row.host||row.destination_ip}`);tr.addEventListener('click',()=>details(row));tr.addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target===tr)details(row);});const add=node=>{const td=element('td');td.append(node);tr.append(td);return td;};
 const addRule=()=>{const cell=add(collectionCell(row));if(editable)decorateRule(cell,row);};
 if(state.tab==='dns'){add(element('span','mono',clock(row.time)));add(addressCell(row.device,row.source_ip,false));add(addressCell(row.host));if(editable)addRule();add(element('span','badge',row.qtype));add(scrollingLine(row.resolver, 'mono'));const node=element('div');node.append(scrollingLine(row.status));if(row.answers?.length)node.append(scrollingLine(row.answers.slice(0,2).join(', '),'secondary'));if(row.status!=='OK')node.classList.add('muted');add(node);add(element('span','numbers',row.latency===null?'—':`${row.latency} мс`));}
 else{const tm=two(clock(row.first_seen),['kedrtm','previous_core'].includes(row.time_source)?'открыто':'впервые замечено',true);add(tm);const dev=element('div','device-cell');dev.append(element('span','device-icon',/phone|Huawei|Infinix|Tablet/i.test(row.device)?'▯':'▣'),addressCell(row.device,row.source_ip,false));add(dev);let label=row.host||row.destination_ip||'—';let sub=row.host?(row.destination_ip?(fake(row.destination_ip)?`FakeIP ${row.destination_ip}`:row.destination_ip):`порт ${row.destination_port}`):(row.dns_names?.length?`DNS: ${row.dns_names.join(', ')}`:`порт ${row.destination_port}`);add(addressCell(label,sub));add(proxyCell(row));addRule();add(element('span','mono',row.network.toUpperCase()));add(connectionState(row));add(element('span','numbers download',traffic(row,'download')));add(element('span','numbers',traffic(row,'upload')));add(element('span','numbers',bytes(row.download_rate)+'/с'));add(element('span','muted',ago(row.last_seen,now)));}
 fragment.append(tr);}$('tbody').replaceChildren(fragment);
}
async function load(){clearTimeout(state.timer);if(state.controller)state.controller.abort();state.controller=new AbortController();const controller=state.controller;try{const response=await transport(state.tab,parameters());if(!response.ok)throw Error(`HTTP ${response.status}`);const data=await response.json();if(controller.signal.aborted)return;state.rows=data.rows;state.total=data.total;const s=data.stats,h=data.health;collectionOptions(data.collections);options('device',data.devices,'Все устройства');options('route',data.routes,'Все прокси');$('stat-active').textContent=s.active.toLocaleString('ru-RU');$('stat-direct').textContent=s.direct.toLocaleString('ru-RU');$('stat-routed').textContent=`${s.vpn} / ${s.zapret}`;$('stat-routed-sub').textContent='VPN / через zapret';$('stat-stored').textContent=`${s.stored.toLocaleString('ru-RU')} в истории · до 6 часов`;$('stat-speed').textContent='↓ '+bytes(s.download_rate)+'/с';$('stat-up').textContent='↑ '+bytes(s.upload_rate)+'/с';$('count-connections').textContent=s.active;$('count-dns').textContent=s.dns;
 const warnings=[];if(!h.api)warnings.push('API KedrTM недоступен. Для части соединений нет данных о прокси.');if(!h.conntrack)warnings.push('Таблица ядра недоступна: прямые соединения не видны.');if(!h.capture)warnings.push('Захват DNS/TLS временно недоступен.');if(h.error)warnings.push(h.error);if(Date.now()/1000-h.sampled>8)warnings.push('Сбор данных задерживается.');$('notice').hidden=!warnings.length;$('notice').textContent=warnings.join(' ');$('live').className='live'+(warnings.length?' error':'');$('live').replaceChildren(element('i'),document.createTextNode(state.paused?'На паузе':warnings.length?'Есть предупреждения':'Наблюдение активно'));renderRows(data.rows,data.now);
 const limit=Number($('limit').value);$('result-count').textContent=data.total?`${state.offset+1}–${Math.min(state.offset+limit,data.total)} из ${data.total.toLocaleString('ru-RU')}`:'0 записей';$('page').textContent=String(Math.floor(state.offset/limit)+1);$('previous').disabled=state.offset===0;$('next').disabled=state.offset+limit>=data.total;$('updated').textContent=`Обновлено ${clock(h.sampled)} · время вашего устройства`;
 localStorage.setItem('router-panel-filters',JSON.stringify(Object.fromEntries(fields.map(id=>[id,$(id).value]))));
 }catch(error){if(!controller.signal.aborted&&error.name!=='AbortError'){$('live').className='live error';$('live').replaceChildren(element('i'),document.createTextNode('Нет связи'));$('notice').hidden=false;$('notice').textContent='Не удалось получить данные роутера. Повторяем автоматически. '+error.message;}}finally{if(!controller.signal.aborted)schedule();}}
function schedule(){clearTimeout(state.timer);if(!state.paused)state.timer=setTimeout(load,Number($('refresh').value));}
for(const id of fields.filter(id=>id!=='search'))$(id).addEventListener('change',()=>{state.offset=0;load();});
let searchTimer;$('search').addEventListener('input',()=>{clearTimeout(searchTimer);searchTimer=setTimeout(()=>{state.offset=0;load();},250);});
$('refresh').addEventListener('change',schedule);$('pause').addEventListener('click',()=>{state.paused=!state.paused;$('pause').textContent=state.paused?'▶ Продолжить':'Пауза';$('pause').setAttribute('aria-pressed',String(state.paused));if(state.paused){clearTimeout(state.timer);$('live').textContent='На паузе';}else load();});
root.querySelectorAll('[data-tab]').forEach(button=>button.addEventListener('click',()=>{state.tab=button.dataset.tab;state.offset=0;state.sort=state.tab==='dns'?'time':'first_seen';state.order='desc';root.querySelectorAll('[data-tab]').forEach(x=>x.classList.toggle('selected',x===button));for(const id of ['route','protocol','collection','connection_state'])$(id).hidden=state.tab==='dns';headers();load();}));
$('previous').addEventListener('click',()=>{state.offset=Math.max(0,state.offset-Number($('limit').value));load();});$('next').addEventListener('click',()=>{state.offset+=Number($('limit').value);load();});
$('export').addEventListener('click',async()=>{const button=$('export');button.disabled=true;try{const response=await transport(state.tab,parameters(true));if(!response.ok)throw Error('CSV недоступен');const url=URL.createObjectURL(await response.blob());const a=element('a');a.href=url;a.download=`router-${state.tab}-${new Date().toISOString().slice(0,10)}.csv`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}catch(error){$('notice').hidden=false;$('notice').textContent=error.message;}finally{button.disabled=false;}});
$('close-dialog').addEventListener('click',()=>$('details').close());$('details').addEventListener('click',e=>{if(e.target===$('details'))$('details').close();});
headers();load();

}});
