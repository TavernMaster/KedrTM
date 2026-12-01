python3 -B - <<'PY'
import hashlib,json,pathlib,sys
sys.path.insert(0,'/opt/router-manager')
import kedr_core_runtime as c,kedr_activation as a,kedr_state
p=pathlib.Path('/etc/kedrtm/first-start')
initialized=pathlib.Path(kedr_state.PATH).is_file()
defaults=len(kedr_state.load()['policy']['catalogs']) if initialized else 0
print(json.dumps({'core': c.status(), 'activation': a.current(), 'operations': len(list(p.glob('*/handover-state.json'))),
                  'policy_initialized': initialized, 'catalogs': defaults,
                  'dhcp_sha256': hashlib.sha256(pathlib.Path('/etc/config/dhcp').read_bytes()).hexdigest()}))
PY
