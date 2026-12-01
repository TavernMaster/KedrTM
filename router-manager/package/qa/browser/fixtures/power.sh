python3 -B - <<'PY'
import hashlib,json,pathlib,subprocess,sys
sys.path.insert(0,'/opt/router-manager')
import kedr_core_runtime,kedr_power,kedr_probe,kedr_uci
def table_present(name):
    return subprocess.run(['nft','list','table','inet',name],capture_output=True).returncode==0
reply=kedr_power.status()
dnsmasq, = (row for row in kedr_uci.read('dhcp').values() if row.get('.type')=='dnsmasq')
servers=dnsmasq.get('server',[])
if isinstance(servers,str):
    servers=[servers]
print(json.dumps({**reply,'policy':hashlib.sha256(pathlib.Path('/etc/kedrtm/policy.json').read_bytes()).hexdigest(),
    'capture':table_present('kedrtm'),'dns_redirect':table_present('lan_dns_filter'),
    'core_running':bool(kedr_core_runtime.Supervisor().get()),
    'interface_dns':dnsmasq.get('noresolv','0')=='0' and all(server.startswith('/') for server in servers)
                    and not dnsmasq.get('resolvfile'),
    'lan_dns_udp_tcp':all(kedr_probe.local_dns('127.0.0.1',host='example.com',tcp=tcp,routing_mark=None)
                        for tcp in (False,True))}))
PY
