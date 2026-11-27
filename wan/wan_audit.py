#!/usr/bin/env python3
import json, os, re, socket, struct, subprocess, sys, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'access', 'exploit'))
sys.path.insert(0, os.path.join(ROOT, 'access'))

from cam_env import CAM_IP, USER, PASS

CAM = sys.argv[1] if len(sys.argv) > 1 else CAM_IP
CAM_PORTS = [80, 554, 34567, 8899, 9527, 9530]

RESULTS = []

def banner(t):
    print('\n' + '=' * 68 + f'\n {t}\n' + '=' * 68)

def ok(m): print(' [+]', m)
def info(m): print('  -', m)
def warn(m): print(' [!]', m)

def add(vector, status, risk, detail=''):
    RESULTS.append((vector, status, risk, detail))

def lan_state():
    banner('1. LAN / gateway / IPv6')
    gw = None
    try:
        out = subprocess.check_output(['ip', 'route'], text=True)
        m = re.search(r'default via (\S+)', out)
        gw = m.group(1) if m else None
        info(f'default gw: {gw}')
    except Exception as e:
        info(f'ip route failed: {e}')
    try:
        out = subprocess.check_output(['ip', '-4', '-o', 'addr', 'show'], text=True)
        for l in out.splitlines():
            if '192.168.' in l:
                info('v4: ' + l.split('inet')[1].strip().split()[0] + '  ' + l.split()[1])
    except Exception:
        pass
    v6 = []
    try:
        out = subprocess.check_output(['ip', '-6', '-o', 'addr', 'show', 'scope', 'global'], text=True)
        for l in out.splitlines():
            mm = re.search(r'inet6 (\S+)', l)
            if mm:
                v6.append(mm.group(1))
                info('v6 global: ' + mm.group(1) + '  ' + l.split()[1])
    except Exception:
        pass
    if not v6:
        info('no global IPv6 on this machine')
    add('LAN', f'gw={gw}', '-', f'{len(v6)} global IPv6')
    return gw, v6

STS = [
    'urn:schemas-upnp-org:device:InternetGatewayDevice:1',
    'urn:schemas-upnp-org:device:InternetGatewayDevice:2',
    'urn:schemas-upnp-org:service:WANIPConnection:1',
    'urn:schemas-upnp-org:service:WANPPPConnection:1',
    'upnp:rootdevice', 'ssdp:all',
]

def ssdp_scan():
    banner('2. UPnP/SSDP discovery (does the router answer? did the cam punch NAT?)')
    locs = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 3)
    s.settimeout(2)
    for st in STS:
        msg = ('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
               f'MAN: "ssdp:discover"\r\nMX: 1\r\nST: {st}\r\n\r\n')
        s.sendto(msg.encode(), ('239.255.255.250', 1900))
    t0 = time.time()
    while time.time() - t0 < 5:
        try:
            data, addr = s.recvfrom(8192)
        except socket.timeout:
            break
        txt = data.decode('latin1', 'replace')
        m = re.search(r'(?im)^location:\s*(\S+)', txt)
        st = re.search(r'(?im)^st:\s*(\S+)', txt)
        if m:
            locs.setdefault((addr[0], m.group(1)), set()).add(st.group(1) if st else '?')
    s.close()
    if not locs:
        ok('no UPnP device answered (router UPnP OFF or unsupported)')
        add('UPnP on router', 'no SSDP answer', 'LOW',
            'cam cannot open ports; manual forward would be the only vector')
    for (ip, loc), sts in locs.items():
        info(f'{ip}  {loc}')
        for st in sorted(sts):
            info(f'    ST={st}')
    return locs

def soap_post(url, service, action, body=''):
    env = ('<?xml version="1.0"?>\r\n<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
           's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
           f'<s:Body><u:{action} xmlns:u="{service}">{body}</u:{action}></s:Body></s:Envelope>')
    req = urllib.request.Request(url, data=env.encode(), headers={
        'Content-Type': 'text/xml; charset="utf-8"',
        'SOAPACTION': f'"{service}#{action}"'})
    return urllib.request.urlopen(req, timeout=5).read().decode('latin1', 'replace')

def igd_audit(locs):
    banner('3. IGD: real external IP + port mapping table')
    found_any = False
    for (ip, loc), _ in locs.items():
        try:
            xml = urllib.request.urlopen(loc, timeout=4).read().decode('latin1', 'replace')
        except Exception:
            continue
        for svc in ('WANIPConnection:1', 'WANPPPConnection:1', 'WANIPConnection:2'):
            m = re.search(r'urn:schemas-upnp-org:service:(%s).*?<controlURL>([^<]+)' % svc, xml, re.S)
            if not m:
                continue
            service = 'urn:schemas-upnp-org:service:' + m.group(1)
            ctrl = urllib.request.urljoin(loc, m.group(2))
            found_any = True
            info(f'IGD {ip}  service={m.group(1)}')
            try:
                r = soap_post(ctrl, service, 'GetExternalIPAddress')
                ip_ext = re.search(r'<NewExternalIPAddress>([^<]+)', r)
                ok(f'WAN IP reported by router: {ip_ext.group(1) if ip_ext else "?"}')
                add('WAN IP (UPnP)', ip_ext.group(1) if ip_ext else '?', '-', '')
            except Exception as e:
                info(f'GetExternalIPAddress failed: {e}')
            n = 0
            leak = []
            for i in range(64):
                try:
                    r = soap_post(ctrl, service, 'GetGenericPortMappingEntry',
                                  f'<NewPortMappingIndex>{i}</NewPortMappingIndex>')
                except Exception:
                    break
                g = lambda tag: (re.search(rf'<{tag}>([^<]*)', r) or [None, ''])[1]
                ext, iclient, iport = g('NewExternalPort'), g('NewInternalClient'), g('NewInternalPort')
                proto, desc, en = g('NewProtocol'), g('NewPortMappingDescription'), g('NewEnabled')
                if not ext:
                    break
                n += 1
                mark = '  <== CAM!' if iclient == CAM else ''
                info(f'map[{i}] {proto} :{ext} -> {iclient}:{iport} en={en} "{desc}"{mark}')
                if iclient == CAM or int(iport or 0) in CAM_PORTS or int(ext or 0) in CAM_PORTS:
                    leak.append((proto, ext, iclient, iport, desc))
            info(f'total mappings: {n}')
            if leak:
                warn(f'{len(leak)} mapping(s) exposing the cam/its ports!')
                add('Port mapping -> cam', f'{len(leak)} exposed', 'HIGH', str(leak))
            else:
                ok('no mapping points at the cam')
                add('Port mapping -> cam', 'none', 'LOW', f'{n} total mappings')
    if not found_any:
        info('no enumerable IGD (confirmed in step 2)')
        add('Port mapping -> cam', 'not enumerable', 'LOW',
            'no UPnP; check manual forwards in router UI')

def public_ip():
    banner('4. Public v4 IP + CGNAT detection')
    pubs = {}
    for name, url in (('v4-a', 'https://api.ipify.org'),
                      ('v4-b', 'https://ifconfig.me/ip'),
                      ('v6',   'https://api6.ipify.org')):
        try:
            pubs[name] = urllib.request.urlopen(url, timeout=5).read().decode().strip()
        except Exception:
            pubs[name] = None
    v4 = pubs.get('v4-a') or pubs.get('v4-b')
    info(f'public v4: {v4}   v6: {pubs.get("v6")}')
    if v4:
        try:
            first = socket.inet_aton(v4)[0]
            cgnat = first == 100
            if cgnat:
                warn(f'{v4} is in 100.64.0.0/10 -> CGNAT: router forwards do NOT expose you')
                add('Public IPv4', v4 + ' (CGNAT)', 'LOW', 'inbound v4 impossible')
            else:
                info('routable public v4 -> manual router forward would expose the cam')
                add('Public IPv4', v4, 'MEDIUM', 'check manual forwards on router')
        except Exception:
            pass
    if pubs.get('v6'):
        info('global IPv6: devices with global v6 may be reachable DIRECTLY')
        info('       (depends on router v6 firewall - XM cam is v4-only, risk is other hosts)')
        add('IPv6', 'global present', 'INFO', 'XM cam does not speak v6; check v6 hosts')
    return v4

def cam_cfg():
    banner('5. Cam WAN config (live via DVRIP)')
    try:
        from dvrip import Dvrip
        d = Dvrip(host=CAM, timeout=6)
        if d.login(USER, PASS).get('Ret') != 100:
            warn('DVRIP login failed - skipping live cfg')
            return None
        ok('DVRIP login ok')
        sections = ['NetWork.Upnp', 'NetWork.UPNP', 'NetWork.Nat', 'NetWork.PMS',
                    'NetWork.NetDDNS', 'NetWork.NetIPFilter', 'fVideo.Cloud',
                    'NetWork.OnlineUpgrade', 'NetWork.CheckNetState']
        live = {}
        for s in sections:
            m, r = d.send(1042, {'Name': s, 'SessionID': '0x%08X' % d.sid})
            if isinstance(r, dict) and r.get('Ret') == 100:
                key = s.split('.', 1)[1]
                live[key] = r.get(key) or r.get(s)
                info(f'{s}: {json.dumps(live[key])[:200]}')
        d.close()
        return live
    except Exception as e:
        info(f'cam unreachable: {e} (offline right now - reference: last export)')
        return None

def cam_outbound():
    banner('6. Cam outbound connections (via RunIperfTest RCE)')
    try:
        import run_cmd
        out = run_cmd.run_cmd('netstat -tn 2>/dev/null || cat /proc/net/tcp; echo ---; cat /etc/resolv.conf 2>/dev/null; echo ---; cat /proc/net/route | head -8', wait=4)
        if not out:
            info('no RCE output (shell missing? run: cam watchdog)')
            return
        txt = out.decode('utf-8', 'replace')
        print(txt)
        est = re.findall(r'\S+\s+(?:\d+\.){3}\d+:(\d+)', txt)
        if 'secu100' in txt or 'umeye' in txt:
            warn('cam still resolves/touches vendor domains')
        info('ESTABLISHED connections above = who the cam talks to right now')
        add('Cam outbound', 'see netstat above', 'INFO',
            'with containment on it should only point at the local host')
    except Exception as e:
        info(f'RCE unavailable: {e}')

def hairpin(v4):
    banner('7. Hairpin self-test (public v4:ports)')
    if not v4:
        info('no public v4 - skip')
        return
    for p in CAM_PORTS:
        try:
            socket.create_connection((v4, p), timeout=3).close()
            warn(f'{v4}:{p} ANSWERED - inbound open!')
            add(f'hairpin :{p}', 'OPEN', 'HIGH', 'port exposed (or loopback)')
        except Exception:
            info(f'{v4}:{p} closed')
    info('note: NAT loopback does not always work from inside - a real external')
    info('      test needs a scan from outside (VPS/phone). Closed != proof.')
    add('Hairpin self-test', 'inconclusive by nature', 'INFO', '')

def verdict():
    banner('VERDICT - external access vectors')
    print(f'{"VECTOR":<28} {"STATUS":<34} {"RISK":<8} DETAIL')
    for v, st, risk, det in RESULTS:
        print(f'{v:<28} {st:<34} {risk:<8} {det[:40]}')
    print('''
Threat model summary for this cam (Xiongmai/XMEye):
  * Direct inbound   : only with a manual port-forward on the router
                       (cam UPnP off + silent router = no automatic hole)
  * CGNAT v4         : if your ISP uses CGNAT, manual forwarding does not expose
  * P2P/XMEye cloud  : main "external" vector - the cam REGISTERS with the
                       cloud and the app connects via UID(=serial)+password.
                       With the cam contained, vendor-cloud no longer sees it.
                       AuthCode=serial => anyone with serial+password could
                       watch the stream (without containment).
  * Cam as pivot     : it already has a known root RCE -> whoever owns the cam
                       owns the LAN (WiFi pass, writable resolv.conf, etc)
  * IPv6             : XM cam does not speak v6; but LAN hosts with global v6
                       depend on the router firewall
''')

def main():
    print(f'WAN AUDIT - {time.strftime("%Y-%m-%d %H:%M:%S")} - target {CAM}')
    lan_state()
    locs = ssdp_scan()
    igd_audit(locs)
    v4 = public_ip()
    cam_cfg()
    cam_outbound()
    hairpin(v4)
    verdict()

if __name__ == '__main__':
    main()
