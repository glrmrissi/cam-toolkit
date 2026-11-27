#!/usr/bin/env python3
import sys, re

WEIGHTS = (22, 3, 25)

def sn_check_digit(sn: str) -> str:
    v = (sum(map(ord, sn[:16])) + 22*ord(sn[16]) + 3*ord(sn[17])
         + 25*ord(sn[18]) - 4) % 18
    return chr(48+v) if v <= 9 else chr(87+v)

def analyze(sn: str) -> dict:
    r = {'sn': sn, 'len_ok': len(sn) == 20}
    if not r['len_ok']:
        r['verdict'] = 'INVALID (length)'
        return r
    r['core']  = sn[:16]
    r['batch'] = sn[16:19]
    r['check'] = sn[19]
    r['core_hex_ok']  = bool(re.fullmatch(r'[0-9a-fA-F]{16}', sn[:16]))
    r['calc']  = sn_check_digit(sn)
    r['check_ok'] = r['calc'] == sn[19]
    r['verdict'] = 'VALID' if r['check_ok'] else f'INVALID (check={r["calc"]})'
    return r

def fmt(r):
    tag = 'OK ' if r.get('check_ok') else 'BAD'
    if 'verdict' not in r or r['verdict'] == 'VALID':
        return f"{tag} {r['sn']}  core={r.get('core','?')} batch={r.get('batch','?')} chk={r.get('check','?')}"
    return f"{tag} {r['sn']}  {r.get('verdict','?')}"

if __name__ == '__main__':
    args = sys.argv[1:]
    if not args:
        print('usage: sn_check.py <serial> [serial2 ...]  |  cat list.txt | sn_check.py -')
        sys.exit(1)
    if args == ['-']:
        args = [l.strip() for l in sys.stdin if l.strip()]
    bad = 0
    for a in args:
        r = analyze(a)
        print(fmt(r))
        if not r.get('check_ok'): bad += 1
    print(f'--- {len(args)} serial(s): {len(args)-bad} valid, {bad} invalid')
