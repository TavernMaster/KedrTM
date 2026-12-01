python3 - <<'PY'
import sys,json,hashlib,pathlib,copy
sys.path.insert(0,'/opt/router-manager')
import kedr_state,kedr_core_runtime,kedr_runtime,kedr_transports
p=kedr_state.load()['policy'];m=next(x for x in p['methods'] if x['kind']=='zapret' and x.get('managed'))
normalized=copy.deepcopy(p);normalized_method=next(x for x in normalized['methods'] if x['id']==m['id']);normalized_method.pop('strategy',None);normalized_method.pop('enabled',None)
configuration=pathlib.Path(kedr_transports.RUN)/m['id']/'nfqws.conf'
actual=configuration.read_text() if configuration.exists() else '';all_status=kedr_runtime.status_all(p);status=all_status.get(m['id'],{})
others={key:value.get('pid') for key,value in all_status.items() if key!=m['id'] and value.get('running')}
print(json.dumps({'id':m['id'],'strategy':m['strategy'],'enabled':m.get('enabled'),'rest_sha256':hashlib.sha256(json.dumps(normalized,sort_keys=True).encode()).hexdigest(),'generation':kedr_core_runtime.status()['generation'],'pid':kedr_core_runtime.Supervisor().get()['pid'],'running':status.get('running',False),'method_pid':status.get('pid'),'method_job_running':status.get('job_running',False),'other_pids':others,'runtime_strategy':'multisplit' if 'multisplit:pos=1,midsld' in actual else 'hostfakesplit' if 'hostfakesplit:host=google.com' in actual else None}))
PY
