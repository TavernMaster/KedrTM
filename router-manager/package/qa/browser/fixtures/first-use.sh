python3 - <<'PY'
import sys,json,pathlib,hashlib,subprocess
sys.path.insert(0,'/opt/router-manager')
import kedr_state,kedr_core_runtime
assert 'armsr/armv8' in pathlib.Path('/etc/openwrt_release').read_text()
assert pathlib.Path('/root/kedrtm-package-lab-only').read_text().strip()=='KedrTM disposable lab'
exists=pathlib.Path(kedr_state.PATH).exists();p=kedr_state.load()['policy'] if exists else None
tables=json.loads(subprocess.check_output(['nft','-j','list','tables'],text=True))['nftables']
print(json.dumps({'initialized':exists,'methods':len(p['methods']) if p else 0,'catalogs':len(p['catalogs']) if p else 0,'assignments':len(p['assignments']) if p else 0,'enabled_methods':sum(bool(m.get('enabled')) for m in p['methods']) if p else 0,'core':kedr_core_runtime.status()['phase'],'dns_sha256':hashlib.sha256(pathlib.Path('/etc/config/dhcp').read_bytes()).hexdigest(),'routes_sha256':hashlib.sha256(subprocess.check_output(['ip','-j','route','show','table','all'])).hexdigest(),'capture_present':any(x.get('table',{}).get('name')=='kedrtm' for x in tables)}))
PY
