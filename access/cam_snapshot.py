#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'exploit'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dvrip import Dvrip
from cam_env import CAM_IP, USER, PASS

OUT = sys.argv[1] if len(sys.argv) > 1 else 'snapshot.jpg'

def snapshot():
    d = Dvrip(host=CAM_IP, timeout=10)
    r = d.login(USER, PASS)
    assert r.get('Ret') == 100, f'login fail {r}'
    m, body = d.send(1560, {'Name': 'Snap', 'SessionID': '0x%08X' % d.sid,
                            'Snap': {'Channel': 0}})
    d.close()
    if isinstance(body, dict):
        raise SystemExit(f'[!] JSON response with no image: {body}')
    start = body.find(b'\xff\xd8\xff')
    if start < 0:
        raise SystemExit(f'[!] no JPEG in body ({len(body)}B) - encoder busy? (stream running?)')
    jpg = body[start:]
    with open(OUT, 'wb') as f:
        f.write(jpg)
    print(f'[+] {OUT}: {len(jpg)} bytes')

if __name__ == '__main__':
    snapshot()
