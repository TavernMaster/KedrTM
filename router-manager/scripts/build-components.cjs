// Reuse existing view bodies as passive LuCI components, without auto-mounting.
const fs = require('node:fs');
const path = require('node:path');
const output = path.join(__dirname, '..', 'luci', 'generated');
fs.mkdirSync(output, {recursive: true});
const source = path.join(__dirname, '..', '..', 'router-panel', 'luci', 'adapter', 'view.js');
const text = fs.readFileSync(source, 'utf8');
if ((text.match(/return view\.extend\(/g) || []).length !== 1 || !text.includes("'require view';")) {
  throw new Error('Unexpected view format: ' + source);
}
const replacement = text.includes("'require baseclass';") ? '' : "'require baseclass';";
const component = text.replace("'require view';", replacement)
  .replace('return view.extend(', 'return baseclass.extend(');
fs.writeFileSync(path.join(output, 'connections_v5.js'), component);
console.log('Built KedrTM journal component.');
