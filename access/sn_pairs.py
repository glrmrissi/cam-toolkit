#!/usr/bin/env python3
import sys, os, json, socket, struct, ipaddress
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'exploit'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dvrip import Dvrip
from cam_env import CAM_IP, USER, PASS

def discover_udp(ip, timeout=1.5):
    body = b'{ "NetWork.IPSearch" : { } }'
    pkt = struct.pack('<BBBBIIHHI', 0xFF,0,0,0,0,0,0,1530,len(body)) + body
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(timeout); s.bind(('0.0.0.0', 34569))
        s.sendto(pkt, (str(ip), 34569))
        while True:
            d, a = s.recvfrom(4096)
            if a[0] == str(ip):
                j = json.loads(d[20:].split(b'\x00')[0] or b'{}')
                return j.get('NetWork.IPSearch', {})
    except Exception:
        return None

def dvrip_probe(ip):
    try:
        socket.create_connection((str(ip), 34567), 1.5).close()
    except OSError:
        return None
    try:
        d = Dvrip(host=str(ip), timeout=6)
        if d.login(USER, PASS).get('Ret') != 100:
            d.close(); return {'ip': str(ip), 'login': 'fail'}
        r = d.send(1020, {'Name': 'SystemInfo'})
        info = r[1] if isinstance(r, tuple) else r
        si = (info or {}).get('SystemInfo', {})
        mac = None
        r2 = d.send(1042, {'Name': 'NetWork.NetCommon', 'SessionID': '0x%08X' % d.sid})
        nc = (r2[1] if isinstance(r2, tuple) else r2) or {}
        for k in ('NetWork.NetCommon', 'NetCommon', 'MAC'):
            v = nc.get(k)
            if isinstance(v, dict): mac = mac or v.get('MAC')
            elif k == 'MAC' and v: mac = v
        d.close()
        return {'ip': str(ip), 'sn': si.get('SerialNo'),
                'model': si.get('DeviceType'), 'hw': si.get('HardWare'),
                'mac_dvrip': mac, 'login': 'ok'}
    except Exception as e:
        return {'ip': str(ip), 'err': str(e)[:60]}

def main():
    targets = sys.argv[1:] or [CAM_IP]
    ips = []
    for t in targets:
        try: ips.extend(str(h) for h in ipaddress.ip_network(t, strict=False).hosts())
        except ValueError: ips.append(t)
    pairs = []
    for ip in ips:
        p = dvrip_probe(ip)
        if p:
            u = discover_udp(ip) or {}
            p['mac'] = u.get('MAC') or u.get('Mac')
            p['sn_disc'] = u.get('SerialNo')
            pairs.append(p)
            print(f"{ip}: {json.dumps(p, ensure_ascii=False)[:200]}")
    fn = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sn_pairs.json')
    json.dump(pairs, open(fn, 'w'), indent=2, ensure_ascii=False)
    print(f'-> {fn}: {len(pairs)} device(s)')
    have = [p for p in pairs if p.get('mac') and p.get('sn')]
    if len(have) >= 2:
        print(f'[+] {len(have)} complete MAC->SN pairs - run the cipher analysis')
    else:
        print(f'[!] only {len(have)} complete pair(s) - plug more cams to break the cipher')

if __name__ == '__main__':
    main()
