#!/usr/bin/env python3
import socket, threading, sys, os, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cam_env import CAM_IP

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except Exception:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

def relay(bind, lport, dhost, dport, label):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, lport))
    srv.listen(8)
    print(f'[+] :{lport} -> {dhost}:{dport}  ({label})', flush=True)
    while True:
        c, addr = srv.accept()
        try:
            up = socket.create_connection((dhost, dport), timeout=8)
        except Exception as e:
            print(f'[-] {label} backend down: {e}', flush=True)
            c.close()
            continue
        threading.Thread(target=pipe, args=(c, up), daemon=True).start()
        threading.Thread(target=pipe, args=(up, c), daemon=True).start()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bind', default='0.0.0.0',
                    help='bind iface (use the tailscale IP to expose only on VPN)')
    ap.add_argument('--kumo', action='store_true', help='relay :8081 -> kumo :4000')
    args = ap.parse_args()
    threading.Thread(target=relay, args=(args.bind, 8554, CAM_IP, 554, 'RTSP'),
                     daemon=True).start()
    threading.Thread(target=relay, args=(args.bind, 8080, CAM_IP, 80, 'HTTP'),
                     daemon=True).start()
    if args.kumo:
        threading.Thread(target=relay, args=(args.bind, 8081, '127.0.0.1', 4000,
                                             'KUMO'), daemon=True).start()
    print('relays up. Remote: rtsp://<this-host>:8554/live/ch00_0', flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass

if __name__ == '__main__':
    main()
