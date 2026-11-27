#!/usr/bin/env python3

def _mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p

def _inv(a):
    if a == 0:
        return 0
    r, b, e = 1, a, 254
    while e:
        if e & 1:
            r = _mul(r, b)
        b = _mul(b, b)
        e >>= 1
    return r

def _rotl(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF

def _mk_sbox():
    sb = []
    for x in range(256):
        i = _inv(x)
        sb.append(i ^ _rotl(i, 1) ^ _rotl(i, 2) ^ _rotl(i, 3) ^ _rotl(i, 4) ^ 0x63)
    return sb

_SBOX = _mk_sbox()
_ISBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _ISBOX[_v] = _i

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

def _expand_key(key):
    rk = list(key)
    i = 16
    rcon_i = 0
    while i < 176:
        t = rk[i - 4:i]
        if i % 16 == 0:
            t = [_SBOX[t[1]], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
            t[0] ^= _RCON[rcon_i]
            rcon_i += 1
        for b in t:
            rk.append(rk[i - 16] ^ b)
            i += 1
    return rk

def _add_rk(s, rk, off):
    return [s[i] ^ rk[off + i] for i in range(16)]

def _inv_sub(s):
    return [_ISBOX[b] for b in s]

def _inv_shift(s):
    return [s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3]]

def _inv_mix(s):
    out = [0] * 16
    for c in range(4):
        i = c * 4
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        out[i]     = _mul(a0, 14) ^ _mul(a1, 11) ^ _mul(a2, 13) ^ _mul(a3, 9)
        out[i + 1] = _mul(a0, 9)  ^ _mul(a1, 14) ^ _mul(a2, 11) ^ _mul(a3, 13)
        out[i + 2] = _mul(a0, 13) ^ _mul(a1, 9)  ^ _mul(a2, 14) ^ _mul(a3, 11)
        out[i + 3] = _mul(a0, 11) ^ _mul(a1, 13) ^ _mul(a2, 9)  ^ _mul(a3, 14)
    return out

def decrypt_block(key16, block16):
    rk = _expand_key(key16)
    s = _add_rk(list(block16), rk, 160)
    for rnd in range(9, 0, -1):
        s = _inv_mix(_add_rk(_inv_sub(_inv_shift(s)), rk, rnd * 16))
    s = _add_rk(_inv_sub(_inv_shift(s)), rk, 0)
    return bytes(s)

def aes128_cbc_decrypt(key16, data):
    out = b''
    prev = b'\x00' * 16
    for i in range(0, len(data) - len(data) % 16, 16):
        blk = data[i:i + 16]
        dec = decrypt_block(key16, blk)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return out

if __name__ == '__main__':
    k = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
    ct = bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
    pt = decrypt_block(k, ct)
    ok = pt == bytes.fromhex('00112233445566778899aabbccddeeff')
    print('AES-128 self-test:', 'OK' if ok else f'FAIL ({pt.hex()})')
