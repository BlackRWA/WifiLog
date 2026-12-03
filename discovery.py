import ipaddress, subprocess, json, socket, concurrent.futures

def network():
    script = "$r=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1; if($r){$a=Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 | Select-Object -First 1; [pscustomobject]@{ip=$a.IPAddress;prefix=$a.PrefixLength;gateway=$r.NextHop;index=$r.InterfaceIndex}|ConvertTo-Json -Compress}"
    return json.loads(subprocess.check_output(['powershell','-NoProfile','-Command',script],text=True,timeout=15))

def discover():
    n=network(); subnet=ipaddress.ip_network(f"{n['ip']}/{n['prefix']}",strict=False)
    if not subnet.is_private or subnet.num_addresses>256: raise ValueError('Only private local networks of /24 or smaller are supported.')
    def ping(ip):
        try: subprocess.run(['ping','-n','1','-w','350',str(ip)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3)
        except subprocess.SubprocessError: pass
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool: list(pool.map(ping,subnet.hosts()))
    return n

def hostname(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except OSError: return 'Unknown'
