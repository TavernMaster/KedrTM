// Local Windows browser check. Uses a separate, temporary headless Edge profile.
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {spawn,execFileSync}=require('node:child_process');
const env=process.env;
if (!env.KEDRTM_QA_URL || !env.KEDRTM_QA_SSH) throw Error('Set KEDRTM_QA_URL and KEDRTM_QA_SSH for the test router');
const dashboard=new URL('/cgi-bin/luci/admin/services/KedrTM',env.KEDRTM_QA_URL).href;
const sshArgs=['-o','BatchMode=yes'];
if (env.KEDRTM_QA_SSH_KEY) sshArgs.push('-i',env.KEDRTM_QA_SSH_KEY);
const remote=script=>execFileSync('ssh',[...sshArgs,'--',env.KEDRTM_QA_SSH,"tr -d '\\r' | sh"],{input:script,encoding:'utf8'});
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
(async()=>{
 const profile=fs.mkdtempSync(path.join(os.tmpdir(),'router-panel-edge-'));
 const process=spawn('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',['--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check','--remote-debugging-port=9237','--user-data-dir='+profile,'about:blank'],{windowsHide:true,stdio:'ignore'});
 let ws,session;
 try{
  let target;
  for(let i=0;i<40;i++){try{target=(await(await fetch('http://127.0.0.1:9237/json')).json()).find(x=>x.type==='page'&&x.url==='about:blank');if(target)break;}catch{}await sleep(250);}
  if(!target)throw Error('Headless browser not available');
  ws=new WebSocket(target.webSocketDebuggerUrl);await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});
  let id=0;const pending=new Map(),errors=[];
  ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);if(p){pending.delete(m.id);m.error?p.reject(Error(m.error.message)):p.resolve(m.result);}}else if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.exception?.description||m.params.exceptionDetails.text);};
  const call=(method,params={})=>new Promise((resolve,reject)=>{const key=++id;pending.set(key,{resolve,reject});ws.send(JSON.stringify({id:key,method,params}));});
  const evaluate=async expression=>{const r=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(r.exceptionDetails.exception?.description||r.exceptionDetails.text);return r.result.value;};
  const until=async expression=>{for(let i=0;i<80;i++){if(await evaluate(expression))return;await sleep(100);}throw Error('Browser condition timed out: '+expression);};
  await call('Runtime.enable');await call('Page.enable');
  // Ephemeral session created with existing SSH root access; never log its ID.
  session=JSON.parse(remote("ubus call session create '{\"timeout\":300}'\n")).ubus_rpc_session;
  remote(`ubus call session set '{"ubus_rpc_session":"${session}","values":{"username":"root","token":"${session}"}}'\nubus call session grant '{"ubus_rpc_session":"${session}","scope":"ubus","objects":[["*","*"]]}'\nubus call session grant '{"ubus_rpc_session":"${session}","scope":"access-group","objects":[["luci-base","read"],["luci-base","write"],["luci-app-router-panel","read"]]}'\n`);
  remote(`ubus call session grant '{"ubus_rpc_session":"${session}","scope":"uci","objects":[["*","read"]]}'\n`);
  await call('Network.enable');
  await call('Network.setCookie',{name:'sysauth_http',value:session,url:dashboard,httpOnly:true,sameSite:'Lax'});
  await call('Page.navigate',{url:dashboard});
  await call('Emulation.setDeviceMetricsOverride',{width:1560,height:1100,deviceScaleFactor:1,mobile:false});
  for(let i=0;i<60;i++){if(await evaluate(`!!document.querySelector('#stat-active') && document.querySelector('#stat-active').textContent!=='—'`))break;await sleep(500);}
  if(!await evaluate(`!!document.querySelector('#stat-active')`))throw Error(JSON.stringify(await evaluate(`({url:location.pathname,body:document.body.innerText.slice(-4000)})`))+' Runtime: '+JSON.stringify(errors));
  if(globalThis.process.env.PANEL_INSPECT_MENU) console.log(await evaluate(`JSON.stringify([...document.querySelectorAll('header,.navbar,.dropdown-menu')].map(x=>({tag:x.tagName,cls:x.className,z:getComputedStyle(x).zIndex,position:getComputedStyle(x).position,html:x.outerHTML.slice(0,500)})))`));
  const menuPoint=await evaluate(`(()=>{const a=document.querySelector('#topmenu a[href$="/services/KedrTM"]').closest('li.dropdown').querySelector(':scope > a');const r=a.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
  await call('Input.dispatchMouseEvent',{type:'mouseMoved',...menuPoint});await sleep(200);
  const menuOverlay=await evaluate(`(()=>{const a=document.querySelector('#topmenu a[href$="/services/KedrTM"]').closest('li.dropdown').querySelector(':scope > a');return [...a.parentElement.querySelectorAll('.dropdown-menu a')].map(link=>{const r=link.getBoundingClientRect(),top=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);return {label:link.textContent,visible:r.height>0,uncovered:top===link||link.contains(top)}})})()`);
  if(!menuOverlay.length||menuOverlay.some(x=>!x.visible||!x.uncovered))throw Error('LuCI menu overlapped: '+JSON.stringify(menuOverlay));
  const screenshots = path.join(__dirname, '../build/screenshots');
  fs.mkdirSync(screenshots, { recursive: true });
  const menuShot=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(screenshots,'preview-header.png'),Buffer.from(menuShot.data,'base64'));
  await call('Input.dispatchMouseEvent',{type:'mouseMoved',x:1,y:1});
  await until(`document.querySelector('#notice').hidden && document.querySelectorAll('#tbody tr').length>1`);
  const summary=await evaluate(`({title:document.title,rows:document.querySelectorAll('#tbody tr').length,notice:document.querySelector('#notice').hidden,live:document.querySelector('#live').textContent})`);
  if(!summary.notice||summary.rows<2)throw Error('Dashboard not populated: '+JSON.stringify(summary));
  const collections=await evaluate(`({columns:document.querySelectorAll('th').length,header:[...document.querySelectorAll('th')].some(x=>x.textContent.includes('Правило')),populated:[...document.querySelectorAll('#tbody .collection-cell')].filter(x=>!['—','Не определена'].includes(x.textContent)).length})`);
  if(collections.columns!==11||!collections.header)throw Error('Collection column failed: '+JSON.stringify(collections));
  await evaluate(`document.querySelectorAll('th button')[4].click()`);await sleep(700);
  await evaluate(`document.querySelector('#collection').value='__defined__';document.querySelector('#collection').dispatchEvent(new Event('change'));`);
  await until(`document.querySelectorAll('#tbody .collection-cell').length>0 && [...document.querySelectorAll('#tbody .collection-cell .primary')].every(x=>!['—','Не определена'].includes(x.textContent))`);
  const collectionFilter=await evaluate(`({defined:document.querySelectorAll('#tbody .collection-cell').length,options:[...document.querySelector('#collection').options].length})`);
  const aligned=await evaluate(`(()=>{const a=document.querySelector('#pause').getBoundingClientRect(),b=document.querySelector('#refresh').getBoundingClientRect();return Math.abs(a.top-b.top)<1&&a.height===b.height})()`);
  if(!aligned)throw Error('Pause and polling controls are misaligned');
  await evaluate(`document.querySelector('#collection').value='';document.querySelector('#collection').dispatchEvent(new Event('change'));`);await sleep(700);
  await evaluate(`document.querySelector('#route').value='DIRECT';document.querySelector('#route').dispatchEvent(new Event('change'));`);await until(`document.querySelectorAll('#tbody .badge').length>0 && [...document.querySelectorAll('#tbody .badge')].every(x=>x.textContent==='DIRECT')`);
  const direct=await evaluate(`({rows:document.querySelectorAll('#tbody tr').length,valid:[...document.querySelectorAll('#tbody .badge')].every(x=>x.textContent==='DIRECT')})`);if(!direct.valid)throw Error('Direct filter failed');
  await evaluate(`document.querySelector('#route').value='';document.querySelector('#route').dispatchEvent(new Event('change'));`);await sleep(700);
  await evaluate(`document.querySelector('#connection_state').value='failed';document.querySelector('#connection_state').dispatchEvent(new Event('change'));`);
  await until(`document.querySelectorAll('#tbody .state.failed').length>0`);
  const failed=await evaluate(`({option:document.querySelector('#connection_state option[value="failed"]').textContent,rows:document.querySelectorAll('#tbody .state').length,valid:[...document.querySelectorAll('#tbody .state')].every(x=>x.classList.contains('failed')),help:!!document.querySelector('#failure-help')})`);
  if(!failed.valid||!failed.rows||failed.help)throw Error('Failed filter did not render correctly: '+JSON.stringify(failed));
  await evaluate(`document.querySelector('#tbody tr').click()`);
  if(!await evaluate(`document.querySelector('#details').open && document.querySelector('#dialog-body').textContent.includes('Признак сбоя')`))throw Error('Failure details missing');
  await evaluate(`document.querySelector('#close-dialog').click()`);
  const failedShot=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(screenshots,'preview-failed.png'),Buffer.from(failedShot.data,'base64'));
  await evaluate(`document.querySelector('th button').click()`);await sleep(700);
  await evaluate(`document.querySelector('#connection_state').value='';document.querySelector('#connection_state').dispatchEvent(new Event('change'));`);await sleep(700);
  await evaluate(`document.querySelector('#tbody tr').click()`);
  if(!await evaluate(`document.querySelector('#details').open`))throw Error('Detail dialog failed');
  await evaluate(`document.querySelector('#close-dialog').click();document.querySelector('#pause').click()`);
  const shot=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(screenshots,'preview-desktop.png'),Buffer.from(shot.data,'base64'));
  await evaluate(`document.querySelector('[data-tab="dns"]').click()`);await sleep(700);
  const dns=await evaluate(`({columns:document.querySelectorAll('th').length,rows:document.querySelectorAll('#tbody tr').length})`);if(dns.columns!==7)throw Error('DNS tab failed');
  await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await sleep(200);
  const mobile=await evaluate(`({body:document.body.scrollWidth,viewport:window.innerWidth})`);if(mobile.body>mobile.viewport+1)throw Error('Mobile page overflow');
  const small=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(screenshots,'preview-mobile.png'),Buffer.from(small.data,'base64'));
  if(errors.length)throw Error(errors.join(', '));
  console.log(JSON.stringify({summary,collections,collectionFilter,aligned,menuOverlay,direct,failed,dns,mobile,runtimeErrors:errors},null,2));
 }finally{if(session)remote(`ubus call session destroy '{"ubus_rpc_session":"${session}"}'\n`);if(ws)ws.close();process.kill();}
})().catch(error=>{console.error(error);process.exitCode=1});



