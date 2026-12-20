// Reuse the dashboard UI as a LuCI module, with styles isolated from the theme.
const fs = require('node:fs');
const path = require('node:path');
const base = path.join(__dirname, '..');
const output = path.join(base, 'luci/generated');
fs.mkdirSync(output, {recursive:true});
const html = fs.readFileSync(path.join(base,'web/index.html'),'utf8')
  .match(/<body>([\s\S]*)<\/body>/)[1]
  .replace(/<a class="brand"[\s\S]*?<\/a>/, '<strong>Соединения и DNS</strong>')
  .replace('<header>', '<div class="panel-header">').replace('</header>', '</div>');
fs.writeFileSync(path.join(output,'dashboard_v2.html'),html);
const app = fs.readFileSync(path.join(base,'web/app.js'),'utf8')
  .replace("const $ = id => document.getElementById(id);", "const $ = id => root.querySelector('#'+id) || controls?.querySelector('#'+id);")
  .replaceAll('document.querySelectorAll(', 'root.querySelectorAll(')
  .replace('fetch(`/api/${state.tab}?${parameters()}`,{signal:state.controller.signal})', 'transport(state.tab,parameters())')
  .replace('fetch(`/api/${state.tab}?${parameters(true)}`)', 'transport(state.tab,parameters(true))');
if (app.includes('fetch(')) throw Error('Unconverted HTTP request');
const appModule = "'use strict';\n'require baseclass';\nreturn baseclass.extend({start:function(root,transport,controls,decorateRule){\n"+app+"\n}});\n";
fs.writeFileSync(path.join(output,'app_v3.js'), appModule);
function scope(css) {
  let output='', cursor=0;
  while(cursor<css.length) {
    const open=css.indexOf('{',cursor);
    if(open<0) break;
    let end=open+1, depth=1;
    for(;depth && end<css.length;end++) {
      if(css[end]==='{') depth++;
      if(css[end]==='}') depth--;
    }
    const selector=css.slice(cursor,open).trim(), body=css.slice(open+1,end-1);
    if(selector.startsWith('@keyframes')) output+=selector+'{'+body+'}';
    else if(/^@(media|supports|container)\b/.test(selector)) output+=selector+'{'+scope(body)+'}';
    else if(!selector.startsWith('@')) {
      output+=selector.split(',').map(s=>s.trim()==='body'?'.router-panel':'.router-panel '+s.trim()).join(',')+'{'+body+'}';
    }
    cursor=end;
  }
  return output;
}
const css=scope(fs.readFileSync(path.join(base,'web/style.css'),'utf8')).replaceAll('.router-panel header', '.router-panel .panel-header');
fs.writeFileSync(path.join(output,'style_v2.css'),css+'\n.router-panel{border-radius:8px;overflow:hidden;min-width:0;position:relative;isolation:isolate;z-index:0}.router-panel main{padding:20px 16px}.router-panel .panel-header{padding:0 16px;height:54px;position:static;z-index:auto}.router-panel [hidden]{display:none!important}.router-panel dialog{margin:auto}.router-panel table{display:table}.router-panel th,.router-panel td{text-align:left}.router-panel h1{color:#e6eaf2}.router-panel nav.tabs{background:none;border:0;box-shadow:none;display:flex;flex-wrap:nowrap;gap:16px;margin:0;padding:0;min-width:0}.router-panel .tabs button{white-space:nowrap;display:inline-flex;align-items:center;margin:0;width:auto;box-shadow:none}.router-panel .refresh-control button,.router-panel #export{white-space:nowrap;flex-shrink:0}.router-panel .refresh-control select{min-width:0}\n');
console.log('Built LuCI dashboard assets');
