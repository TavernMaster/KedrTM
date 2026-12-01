python3 -B - <<'PY'
import hashlib, json, pathlib, sys
sys.path.insert(0, '/opt/router-manager')
import kedr_core_runtime, kedr_runtime, kedr_state
p = kedr_state.load()
core = kedr_core_runtime.Supervisor().get()
print(json.dumps({
    'policy': p['revision'], 'generation': kedr_core_runtime.read_state()['generation'], 'core_pid': core['pid'],
    'method_pids': {id: row['pid'] for id, row in kedr_runtime.status_all(p['policy']).items() if row.get('running')},
    'network': {n: hashlib.sha256(pathlib.Path('/etc/config', n).read_bytes()).hexdigest()
                for n in ('network', 'dhcp', 'firewall')},
}))
PY
