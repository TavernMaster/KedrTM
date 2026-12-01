python3 - <<'PY'
import json,sys,pathlib,hashlib
sys.path.insert(0,'/opt/router-manager')
import kedr_core_runtime as c,kedr_state,kedr_runtime
s=kedr_state.load();print(json.dumps({'revision':s['revision'],'core':c.status(),'methods':{k:v.get('pid') for k,v in kedr_runtime.status_all(s['policy']).items()},'dhcp':hashlib.sha256(pathlib.Path('/etc/config/dhcp').read_bytes()).hexdigest(),'firewall':hashlib.sha256(pathlib.Path('/etc/config/firewall').read_bytes()).hexdigest()}))
PY
