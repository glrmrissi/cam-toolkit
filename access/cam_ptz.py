#!/usr/bin/env python3
import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'exploit'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dvrip import Dvrip
from cam_env import CAM_IP, USER, PASS

DIRS = {
    'left': 'DirectionLeft', 'right': 'DirectionRight',
    'up': 'DirectionUp', 'down': 'DirectionDown',
}

def ptz(d, command, preset):
    return d.send(1400, {'Name': 'OPPTZControl', 'SessionID': '0x%08X' % d.sid,
                         'OPPTZControl': {'Command': command,
                                          'Parameter': {'Channel': 0, 'Step': 10,
                                                        'Preset': preset, 'Tour': 0}}})

def main():
    if len(sys.argv) < 2 or sys.argv[1] not in list(DIRS) + ['stop']:
        raise SystemExit('usage: cam_ptz.py <left|right|up|down|stop> [duration_sec]')
    cmd = sys.argv[1]
    dur = float(sys.argv[2]) if len(sys.argv) > 2 else 0.6
    d = Dvrip(host=CAM_IP, timeout=8)
    assert d.login(USER, PASS).get('Ret') == 100, 'login fail'
    if cmd == 'stop':
        m, r = ptz(d, 'DirectionLeft', -1)
        print('stop ->', r.get('Ret') if isinstance(r, dict) else r)
    else:
        m, r = ptz(d, DIRS[cmd], 65535)
        print(f'{cmd} start ->', r.get('Ret') if isinstance(r, dict) else r)
        time.sleep(dur)
        m, r = ptz(d, DIRS[cmd], -1)
        print(f'{cmd} stop ->', r.get('Ret') if isinstance(r, dict) else r)
    d.close()

if __name__ == '__main__':
    main()
