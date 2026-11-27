#!/usr/bin/env python3
import sys, random, argparse, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sn_check import sn_check_digit

HEX = '0123456789abcdef'
ALNUM36 = '0123456789abcdefghijklmnopqrstuvwxyz'

def make(core=None, batch=None, rng=None):
    r = rng or random
    core = core or ''.join(r.choice(HEX) for _ in range(16))
    batch = batch or ''.join(r.choice(ALNUM36) for _ in range(3))
    if len(core) != 16 or len(batch) != 3:
        raise SystemExit('core=16 chars, batch=3 chars')
    sn = core + batch + '?'
    return core + batch + sn_check_digit(sn)

def main():
    ap = argparse.ArgumentParser(description='XM serial generator for own devices (fuzz, inventory validation, harness tests)',
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('-n', type=int, default=1, help='count')
    ap.add_argument('-o', metavar='FILE', help='output (default stdout)')
    ap.add_argument('--core', help='16 hex chars core')
    ap.add_argument('--batch', help='3 chars batch')
    ap.add_argument('--seed', type=int, help='seed for reproducibility')
    ap.add_argument('--check-list', metavar='FILE',
        help='file with "core+batch" (19 chars) per line -> completes the check digit')
    a = ap.parse_args()

    rng = random.Random(a.seed) if a.seed is not None else random
    out = open(a.o, 'w') if a.o else sys.stdout
    try:
        if a.check_list:
            for line in open(a.check_list):
                s = line.strip()
                if not s: continue
                if len(s) != 19:
                    print(f'# skip {s!r}: expected 19 chars', file=sys.stderr); continue
                print(s + sn_check_digit(s + '?'), file=out)
        else:
            for _ in range(a.n):
                print(make(a.core, a.batch, rng), file=out)
    finally:
        if a.o: out.close()

if __name__ == '__main__':
    main()
