python3 -B - <<'PY'
import hashlib,json,sys
sys.path.insert(0,'/opt/router-manager')
import kedr_core_runtime as c,kedr_jobs as j,kedr_runtime as r,kedr_state as s
policy=s.load()['policy']
active=r.read_json(j.ROOT+'/active.json').get('job')
print(json.dumps({'network':hashlib.sha256(json.dumps(policy['network'],sort_keys=True).encode()).hexdigest(),
  'methods':hashlib.sha256(json.dumps(policy['methods'],sort_keys=True).encode()).hexdigest(),
  'assignments':policy['assignments'],'formats':{x['id']:x.get('format') for x in policy['catalogs']},
  'pids':{key:value.get('pid') for key,value in r.status_all(policy).items()},
  'core':c.status(),'job':j.status(active) if active else None}))
PY
