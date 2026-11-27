# Serial (SN/UID) algorithm - RE of Sofia.bin

The device serial is a 20-char string - it is the UID the ICSee/XMEye app uses.

## Origin (chain resolved via disasm)

```
uboot "xm_serial" (factory programming)
   -> armboot params -> /proc/xm/xminfo "ID"
   -> libdvr __sys_get_serialnumber:
       get_armboot_para("ID")   ; reads /proc/xm/xminfo field ID
       ID != "000000000000000000" ? serial = ID : fallback
       fallback -> NetGetMAC("eth0")
   -> Sofia builds SN from "MacInEncrypto" (encrypted MAC)
   -> persists in Json/Dev -> TokenUpload.SN (cloud upload registration)
```

**This unit**: `/proc/xm/xminfo` -> `ID:NULL` -> the SN came from the
MAC/generation path, not from a uboot-programmed ID.

## SN structure (20 chars - `strlen==0x14` enforced @ Sofia 0x3fb20)

```
xxxxxxxxxxxxxxxxzzzc
[0:16]  core - 8 bytes hex ("MacInEncrypto")
[16:19] batch/variant (individual weights in the checksum)
[19]    check digit
```

## Check digit - VERIFIED (Sofia @ 0x3fb2c-0x3fb88)

```
check = ( sum(sn[i], i=0..15) + 22*sn[16] + 3*sn[17] + 25*sn[18] - 4 ) mod 18
if check <= 9: char = '0' + check
else:          char = 'a' + check - 10        (base-36)
```

Python:
```python
def sn_check(sn):  # sn = 20 chars
    v = (sum(map(ord, sn[:16])) + 22*ord(sn[16]) + 3*ord(sn[17])
         + 25*ord(sn[18]) - 4) % 18
    return chr(48+v) if v <= 9 else chr(87+v)   # '0'..'9','a'..
```

Real test: `sum=5718 mod18=12 -> 'c'` == sn[19] OK

## Layouts per variant (disasm @ 0x3fdd0)

- `devinfo.type` dictates the format: paths for type 4 (`%d%s%s` @0x3f258),
  type 3 (`%s%s%s` + letter encoder @0x3f088), type 2/data<=2018, default.
- Letter encoder (@0x3f150): `byte -> %25 -> +'a'` produces 'a'..'y' +
  shift `i..q -> +1` (@0x3f1a4) - origin of the non-hex chars (`r`,`x`).
- "default MAC" path (@0x3fd24): `snprintf("%012llx", MAC+5)` when
  MAC is in {"000000","000b3f000001","000046344566","000023344566"} or
  byte sum <=10000 - SN built from synthetic MAC 000000000000.
- Valid MAC (sum >10000): another path uses `"%llu"` of the 6-byte sum.
- `pTlvSN[19]` - the SN also arrives/leaves as a 20B TLV ("tutk sn invalid"
  message shows validation on TLV parse).

## Open (next RE step)

- **MAC->core cipher**: the 16-char core is not plain XOR/hex of the
  interface MACs - it is the "MacInEncrypto". Keys
  `GeneralMacInCrypto`/`OEMMacInCrypto`/`appEncryptoSerIP` in Sofia
  (strings @ 4453074/4453093/4332049); probably TEA/AES with embedded
  key - emulate via Unicorn.
- Enumerability implication: if the core is a reversible cipher of the MAC,
  serial ~ MAC: known XM OUIs (D8:3E:EB = AltoBeam) shrink the search
  space to ~2^24 per OUI - SN **is** weak as a secret, as suspected.

## Evidence locations

- `libdvr __sys_get_serialnumber` @ 0x10a08; `get_armboot_para` @ 0x1305c
- Validator/checksum: Sofia @ 0x3faf0-0x3fbdc
- Generator `%012llx`/`%02d`: Sofia @ 0x3ef00-0x3f078
- Letter decoder: Sofia @ 0x3f088, 0x3f258
- devinfo.type dispatch: Sofia @ 0x3fdc0-0x3ff50
- Strings: `tutk sn invalid` @ 0x43177d, `GeneralMacInEncrypto is default`
  @ 0x4317ee, `%012llx%02d%02d%02d` @ 0x43160c
