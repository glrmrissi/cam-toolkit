#!/usr/bin/env python3
import sys, os, socket, struct, json, time, subprocess, argparse, threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'exploit'))
sys.path.insert(0, HERE)
from dvrip import Dvrip
from cam_env import CAM_IP, USER, PASS

RTSP = f'rtsp://{USER}:{PASS}@{CAM_IP}:554/live/ch00_0'

def log(*a):
    print('[%s]' % time.strftime('%H:%M:%S'), *a, flush=True)

def notify(title, body):
    try:
        subprocess.Popen(['notify-send', '-a', 'cam', title, body],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

def snapshot(out_path):
    try:
        d = Dvrip(host=CAM_IP, timeout=8)
        if d.login(USER, PASS).get('Ret') != 100:
            d.close(); return False
        m, body = d.send(1560, {'Name': 'Snap', 'SessionID': '0x%08X' % d.sid,
                                'Snap': {'Channel': 0}})
        d.close()
        if isinstance(body, dict):
            return False
        start = body.find(b'\xff\xd8\xff')
        if start < 0:
            return False
        open(out_path, 'wb').write(body[start:])
        return True
    except Exception:
        return False

def record_clip(out_path, secs):
    try:
        subprocess.run(['ffmpeg', '-y', '-v', 'error', '-rtsp_transport', 'tcp',
                        '-i', RTSP, '-t', str(secs), '-c', 'copy', out_path],
                       timeout=secs + 20, capture_output=True)
        return os.path.getsize(out_path) > 10000
    except Exception:
        return False

def recv_frame(sock):
    head = b''
    while len(head) < 20:
        c = sock.recv(20 - len(head))
        if not c:
            raise ConnectionError('closed')
        head += c
    msgid = struct.unpack('<H', head[14:16])[0]
    size = struct.unpack('<I', head[16:20])[0]
    body = b''
    while len(body) < size:
        c = sock.recv(size - len(body))
        if not c:
            raise ConnectionError('closed')
        body += c
    return msgid, body

def parse_event(body):
    try:
        j = json.loads(body.split(b'\x00')[0].decode('utf-8', 'replace'))
    except Exception:
        return None, None
    info = j.get('AlarmInfo', j)
    ev = info.get('Event') or info.get('Type') or info.get('Name')
    rule = info.get('RuleID') or info.get('RuleIndex') \
        or (info.get('Info') or {}).get('RuleID')
    return ev, rule

def alarm_loop(args):
    while True:
        try:
            d = Dvrip(host=CAM_IP, timeout=10)
            if d.login(USER, PASS).get('Ret') != 100:
                raise ConnectionError('login fail')
            m, r = d.send(1500, {'Name': '', 'SessionID': '0x%08X' % d.sid})
            if not (isinstance(r, dict) and r.get('Ret') == 100):
                raise ConnectionError(f'subscribe 1500 failed: {r}')
            log('subscribed - listening for 1504 events...')
            d.s.settimeout(30)
            last_ka = time.time()
            while True:
                try:
                    msgid, body = recv_frame(d.s)
                except socket.timeout:
                    msgid = None
                if msgid == 1504:
                    ev, rule = parse_event(body)
                    log(f'EVENT: {ev} rule={rule} ({len(body)}B)')
                    if args.events and not any(
                            e.lower() in str(ev).lower() for e in args.events):
                        continue
                    ts = time.strftime('%Y%m%d_%H%M%S')
                    base = os.path.join(args.dir, f'{ts}_{ev or "evt"}')
                    jpg = base + '.jpg'
                    mp4 = base + '.mp4'
                    got_jpg = snapshot(jpg)
                    notify('CAM ' + str(ev or 'event'),
                           f'rule={rule} {"snap+clip" if got_jpg else "clip"}')
                    log(f'  snapshot -> {jpg}' if got_jpg else '  snapshot failed')
                    threading.Thread(target=lambda: (
                        log(f'  clip -> {mp4}' if record_clip(mp4, args.clip_seg)
                            else '  clip failed')), daemon=True).start()
                if time.time() - last_ka > 25:
                    try:
                        d.send(1006, {'Name': 'KeepAlive',
                                      'SessionID': '0x%08X' % d.sid})
                    except Exception:
                        raise ConnectionError('keepalive failed')
                    last_ka = time.time()
        except Exception as e:
            log('conn dropped:', e, '- reconnecting in 10s')
            try:
                d.close()
            except Exception:
                pass
            time.sleep(10)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--clip-seg', type=int, default=12)
    ap.add_argument('--events', default='Human,Motion,PEA',
                    help='substring filter (default Human,Motion,PEA); empty=all')
    ap.add_argument('--dir', default=os.path.join(HERE, '..', 'rec'))
    args = ap.parse_args()
    args.events = [e.strip() for e in args.events.split(',') if e.strip()]
    os.makedirs(args.dir, exist_ok=True)
    log(f'cam_alarmd started -> {args.dir}  filters={args.events}')
    alarm_loop(args)

if __name__ == '__main__':
    main()
