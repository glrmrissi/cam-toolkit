#!/usr/bin/env python3
import sys, os, socket, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'exploit'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dvrip import Dvrip, sofia_hash
from cam_env import CAM_IP, USER, PASS

PORTS = [
    (80,    'HTTP',        'web facade / resetpwd.cgi / webcapture.jpg'),
    (554,   'RTSP',        'H264 stream (digest)'),
    (34567, 'DVRIP',       'Xiongmai binary SDK (login/commands)'),
    (34569, 'IPSEARCH',    'UDP discovery + RandomAcc leak'),
    (8899,  'ONVIF/SOAP',  'gSOAP - admin:blank boot-race ~1s'),
    (4444,  'SHELL-bb',    'our nc+camsh tokened shell (RAM-only)'),
    (12901, 'XM-DEBUG',    '5-stage RSA debug daemon'),
]

def tcp_probe(port, timeout=1.5):
    t0 = time.time()
    try:
        socket.create_connection((CAM_IP, port), timeout=timeout).close()
        return True, (time.time() - t0) * 1000
    except Exception:
        return False, None

def udp_probe(port, timeout=1.5):
    import struct
    body = b'{ "NetWork.IPSearch" : { } }'
    pkt = struct.pack('<BBBBIIHHI', 0xFF, 0, 0, 0, 0, 0, 0, 1530, len(body)) + body
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(timeout)
    try:
        s.bind(('0.0.0.0', 34569))
        s.sendto(pkt, (CAM_IP, 34569))
        data, addr = s.recvfrom(4096)
        return addr[0] == CAM_IP, len(data)
    except Exception:
        return False, None
    finally:
        s.close()

def main():
    print(f'=== cam_status  target {CAM_IP}  {time.strftime("%Y-%m-%d %H:%M:%S")} ===\n')
    any_up = False
    print(f'{"PORT":>7} {"SVC":<11} {"STATE":<8} INFO')
    for port, name, desc in PORTS:
        if port == 34568:
            ok, ms = udp_probe(port)
            info = f'{ms}B response' if ok else '-'
        else:
            ok, ms = tcp_probe(port)
            info = f'{ms:.0f}ms' if ms is not None else '-'
        any_up = any_up or ok
        print(f'{port:>7} {name:<11} {"OPEN" if ok else "closed":<8} {info:<10} {desc}')

    if not any_up:
        print('\n[!] camera OFFLINE/unreachable - nothing to do until it comes back')
        return 2

    print()
    try:
        d = Dvrip(host=CAM_IP, timeout=5)
        r = d.login(USER, PASS)
        if r.get('Ret') == 100:
            print(f'[+] DVRIP login {USER}: Ret 100 (session {r.get("SessionID")})')
            m, info = d.send(1020, {'Name': 'SystemInfo', 'SessionID': '0x%08X' % d.sid})
            si = info.get('SystemInfo', info) if isinstance(info, dict) else {}
            if si:
                print(f'    model {si.get("DeviceModel","?")} | hw {si.get("HardWare","?")}')
                print(f'    fw {si.get("SoftWareVersion","?")} | sn {si.get("SerialNo","?")}')
                print(f'    build {si.get("BuildTime","?")} | runtime {si.get("DeviceRunTime","?")}')
            d.close()
        else:
            print(f'[-] DVRIP login {USER}: Ret {r.get("Ret")} - creds changed?')
            print('    recovery: resetpwd.cgi / RandomAcc (wan/README.md) / ONVIF boot-race')
            d.close()
    except Exception as e:
        print(f'[-] DVRIP error: {e}')

    print()
    print('Actions:  cam shell | cam watchdog | cam snapshot | cam stream --play | cam run "cmd"')
    return 0

if __name__ == '__main__':
    sys.exit(main())
