#!/usr/bin/env python3
import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'exploit'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dvrip import Dvrip
from cam_env import CAM_IP, USER, PASS

def get(d, section):
    m, r = d.send(1042, {'Name': section, 'SessionID': '0x%08X' % d.sid})
    if isinstance(r, dict) and r.get('Ret') == 100:
        if section in r:
            return r[section]
        key = section.split('.', 1)[1] if '.' in section else section
        return r.get(key, r)
    return r

def set_cfg(d, section, value):
    m, r = d.send(1040, {'Name': section, 'SessionID': '0x%08X' % d.sid,
                         section: value})
    return r

def merge(base, patch):
    if isinstance(base, dict) and isinstance(patch, dict):
        out = dict(base)
        for k, v in patch.items():
            out[k] = merge(base.get(k), v) if k in base else v
        return out
    if isinstance(base, list) and isinstance(patch, list):
        out = list(base)
        for i, v in enumerate(patch):
            if i < len(out):
                out[i] = merge(out[i], v)
            else:
                out.append(v)
        return out
    return patch

def main():
    if len(sys.argv) < 3:
        print(__doc__ or 'usage: cam_config.py <get|set> <section> [json|--file f]')
        sys.exit(1)
    op, section = sys.argv[1], sys.argv[2]
    d = Dvrip(host=CAM_IP, timeout=8)
    assert d.login(USER, PASS).get('Ret') == 100, 'login fail'

    if op == 'get':
        print(json.dumps(get(d, section), indent=2, ensure_ascii=False))
    elif op == 'set':
        if len(sys.argv) < 4:
            raise SystemExit('set needs JSON or --file')
        patch = json.load(open(sys.argv[4])) if sys.argv[3] == '--file' \
            else json.loads(sys.argv[3])
        cur = get(d, section)
        if not isinstance(cur, (dict, list)):
            raise SystemExit(f'GET failed: {cur}')
        new = merge(cur, patch)
        r = set_cfg(d, section, new)
        print('SET ->', r)
        print('verify:', json.dumps(get(d, section), ensure_ascii=False)[:400])
    else:
        raise SystemExit(f'unknown op: {op}')
    d.close()

if __name__ == '__main__':
    main()
