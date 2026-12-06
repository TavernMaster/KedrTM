// Reuse existing view bodies as passive LuCI components, without auto-mounting.
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..', '..');
const output = path.join(root, 'modules', 'journal', 'luci');
const source = path.join(root, 'router-panel', 'luci', 'adapter', 'view.js');
const text = fs.readFileSync(source, 'utf8');
if ((text.match(/return view\.extend\(/g) || []).length !== 1 || !text.includes("'require view';")) {
  throw new Error('Unexpected view format: ' + source);
}
const replacement = text.includes("'require baseclass';") ? '' : "'require baseclass';";
const component = text.replace("'require view';", replacement)
  .replace('return view.extend(', 'return baseclass.extend(')
  .replace('routerpanel.app_v3', 'routermanager.journal.app_v1')
  .replace('luci.router-panel', 'luci.kedrtm-journal')
  .replace('routerpanel/dashboard_v2.html', 'routermanager/journal/dashboard_v1.html')
  .replace('routerpanel/style_v2.css', 'routermanager/journal/style_v1.css');
fs.writeFileSync(path.join(output, 'connections.js'), component);
console.log('Built KedrTM journal component.');
