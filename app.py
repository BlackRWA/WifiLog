import discovery
import psutil, socket, platform, time, threading, json
import os, sqlite3, subprocess, ipaddress, secrets, re
from flask import Flask, render_template, request, jsonify, session, abort
from werkzeug.security import check_password_hash, generate_password_hash
app=Flask(__name__); app.secret_key=os.environ.get('SECRET_KEY') or secrets.token_hex(32)
DB=os.path.join(os.path.dirname(__file__),'wifi.db')
PASSWORD=generate_password_hash(os.environ.get('WIFILOG_PASSWORD') or secrets.token_urlsafe(32))
def db():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.executescript('CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, ip TEXT, last_seen TEXT); CREATE TABLE IF NOT EXISTS logs(time TEXT DEFAULT CURRENT_TIMESTAMP, event TEXT);')
with db() as c:
 if 'hostname' not in [r[1] for r in c.execute('PRAGMA table_info(devices)')]: c.execute("ALTER TABLE devices ADD COLUMN hostname TEXT DEFAULT 'Unknown'")
def command(args):
 try: return subprocess.check_output(args,text=True,errors="replace",timeout=10,stderr=subprocess.DEVNULL).strip()
 except (OSError,subprocess.SubprocessError): return ''
@app.route('/',methods=['GET','POST'])
def home():
 if request.method=='POST':
  if not check_password_hash(PASSWORD,request.form.get('password','')): return 'Invalid password',401
  session['admin']=True; session['csrf']=secrets.token_hex(24)
 return render_template('index.html',admin=session.get('admin'),csrf=session.get('csrf',''))
@app.before_request
def guard():
 if request.path.startswith('/api/'):
  if not session.get('admin'): abort(401)
  if request.method=='POST' and request.headers.get('X-CSRF')!=session.get('csrf'): abort(403)
def wifi_name():
 output=command(['netsh','wlan','show','interfaces'])
 match=re.search(r'^\s*SSID\s*:\s*(.+)$',output,re.M)
 return match.group(1).strip() if match else os.environ.get('WIFI_SSID','Unavailable (check Wi-Fi and location permissions)')
@app.get('/api/status')
def status():
 with db() as c:
  devices=[dict(r) for r in c.execute('SELECT * FROM devices ORDER BY last_seen DESC')]; logs=[dict(r) for r in c.execute('SELECT * FROM logs ORDER BY rowid DESC LIMIT 50')]
 try: n=discovery.network()
 except Exception: n={}
 return jsonify(ssid=wifi_name(),route=command(['ipconfig']),devices=devices,logs=logs,gateway=n.get('gateway',''))
@app.post('/api/scan')
def scan():
 # Passive discovery from the local neighbor cache; no spoofing or deauthentication.
 try: n=discovery.discover()
 except Exception as e: return jsonify(error=str(e)),400
 rows=command(['arp','-a', '-N', n['ip']]).splitlines(); count=0
 with db() as c:
  for line in rows:
   p=line.split()
   if len(p)<3 or not re.fullmatch(r'(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}',p[1]): continue
   mac=p[1].lower().replace('-',':')
   try: ip=ipaddress.IPv4Address(p[0])
   except ValueError: continue
   if ip.is_multicast or ip.is_unspecified or int(mac[:2],16)&1 or mac=='00:00:00:00:00:00': continue
   c.execute('INSERT INTO devices(mac,ip,last_seen) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip,last_seen=CURRENT_TIMESTAMP',(mac,str(ip))); count+=1
   c.execute('UPDATE devices SET hostname=? WHERE mac=?',(discovery.hostname(str(ip)),mac))
  c.execute('INSERT INTO logs(event) VALUES(?)',(f'Neighbor cache refreshed: {count} entries',))
 return jsonify(count=count)
with db() as c:
 c.executescript('CREATE TABLE IF NOT EXISTS controls(mac TEXT PRIMARY KEY, state TEXT); CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);')
lock=threading.Lock()
previous=None
usage=0
@app.get('/api/host')
def host():
 global previous, usage
 counters=psutil.net_io_counters(); now=time.monotonic()
 with lock:
  up=down=0
  if previous:
   t,s,r=previous; elapsed=max(now-t,0.001); ds=max(0,counters.bytes_sent-s); dr=max(0,counters.bytes_recv-r); up=ds/elapsed; down=dr/elapsed; usage+=ds+dr
  previous=(now,counters.bytes_sent,counters.bytes_recv)
  total=usage
 with db() as c:
  row=c.execute("SELECT value FROM settings WHERE key='quota'").fetchone(); quota=int(row[0]) if row else 0
  controls=dict(c.execute('SELECT mac,state FROM controls').fetchall())
 dns={}
 script='Get-DnsClientCache | Select-Object Entry,Data,Type | ConvertTo-Json -Compress'
 try:
  entries=json.loads(command(['powershell','-NoProfile','-Command',script]) or '[]') or []
  if isinstance(entries,dict): entries=[entries]
  for e in entries:
   try: dns[str(ipaddress.ip_address(e.get('Data','')))]=str(e.get('Entry',''))
   except (ValueError,TypeError): pass
 except (ValueError,TypeError): pass
 connections=[]; error=''
 try:
  for x in psutil.net_connections(kind='inet'):
   if not x.raddr: continue
   try: name=psutil.Process(x.pid).name() if x.pid else 'Unknown'
   except (psutil.Error,OSError): name='Unknown'
   connections.append(dict(local=f'{x.laddr.ip}:{x.laddr.port}',remote=x.raddr.ip,port=x.raddr.port,dns=dns.get(x.raddr.ip,''),process=name,protocol='TCP' if x.type==socket.SOCK_STREAM else 'UDP',state=x.status))
 except (psutil.Error,OSError) as e: error=str(e)
 interfaces={k:[a.address for a in v if a.family in (socket.AF_INET,socket.AF_INET6,psutil.AF_LINK)] for k,v in psutil.net_if_addrs().items()}
 return jsonify(host=socket.gethostname(),os=platform.platform(),interfaces=interfaces,up=up,down=down,total=total,quota=quota,controls=controls,connections=connections,dns=[dict(ip=k,name=v) for k,v in dns.items()],error=error)
@app.post('/api/quota')
def quota():
 try:
  mb=float(request.json['mb']); assert 0<=mb<=10000000
  value=int(mb*1000000)
 except (ValueError,TypeError,KeyError,AssertionError,OverflowError): return jsonify(error='Invalid quota'),400
 with db() as c:
  c.execute("INSERT OR REPLACE INTO settings VALUES('quota',?)",(str(value),)); c.execute('INSERT INTO logs(event) VALUES(?)',(f'Host warning quota set to {mb} MB',))
 return jsonify(message='Warning quota saved; no traffic enforcement.')
@app.post('/api/control')
def control():
 data=request.get_json() or {}; mac=data.get('mac',''); action=data.get('action','')
 if action not in ('Block','Unblock','Disconnect'): return jsonify(error='Invalid action'),400
 with db() as c:
  if not c.execute('SELECT 1 FROM devices WHERE mac=?',(mac,)).fetchone(): return jsonify(error='Unknown device'),404
  c.execute('INSERT OR REPLACE INTO controls VALUES(?,?)',(mac,action)); c.execute('INSERT INTO logs(event) VALUES(?)',(f'SIMULATION: {action} {mac}; no network change',))
 return jsonify(message=f'Simulated {action}; no network change.')
if __name__=='__main__':
 if not os.environ.get('WIFILOG_PASSWORD'): raise SystemExit('Set WIFILOG_PASSWORD before starting.')
 app.run(host='127.0.0.1',port=5000)
