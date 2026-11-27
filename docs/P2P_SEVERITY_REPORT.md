# Severity report - XM camera P2P/XMEye exposure

**Target:** X6S-WEQ-H @ `<uid>` (device serial)

## What was proven live (this session)

| Proof | Result |
|-------|--------|
| Cam re-registers on the real cloud when NatEnable is re-enabled | persistent `:6510 ESTABLISHED` to an XM fleet node (load-balanced) |
| XM cloud alive and functional | `secu100.net` answers mydns (NatServers) and eznat (server list + presence ack) |
| Blind directory | cloud serves **any serial** - even `zzzdevintestproof000` (fake) got a NatServer node; presence ack accepted with no hardware verification |
| Identity = protocol, not hardware | presence for **our serial announced from my PC** (different IP than the cam) was accepted - the cloud cannot tell the difference |
| SN checksum broken | check-digit algorithm reversed from Sofia.bin and **verified**: `(sum[0:16]+22*s16+3*s17+25*s18-4) mod 18` base36 |
| ICSee app on 4G (WiFi off) | cam online/video - **the same route a stranger would use** |

## The full attack chain (what a stranger would do)

```
1. Get the UID (serial)          <- semi-public:
   - resetpwd.cgi GetDevInfo PRE-AUTH (leaks SerialNo) - proven on our cam
   - UDP discovery IPSEARCH :34569 (LAN broadcast)
   - product label/QR, MAC->SN if the cipher is reversible (RE in progress)

2. Get the password              <- real leaks:
   - RandomAcc: admin creds AES-128-CBC encrypted with a key derived
     from the clock (SN[1:7]+HH:MM:SS) -> offline-breakable, leaks on broadcast
   - /var/NetIPTokenInfo in plaintext (RCE/file read)
   - unchanged factory defaults (blank admin, 6-char RandomPwd)

3. Open ICSee/XMEye from any country
   -> XM cloud routes through the cam's :6510 connection
   -> full DVRIP: video, audio, PTZ, config, and the same vulns
      that give root RCE (ConfigImport traversal etc.)
```

**Zero port-forward needed** - the tunnel goes from the cam out to the cloud,
punching NAT/CGNAT from inside. Your IP can change, the ISP can rotate,
nothing changes: the bond is the UID.

## Why it is severe - assessment

| Dimension | Assessment |
|-----------|------------|
| **Confidentiality** | Video+audio from inside homes - continuous feed, no indication to the owner |
| **Integrity** | Via cloud: PTZ, config, reboot, and documented RCE -> root |
| **Scale** | Entire OEM ecosystem (XM/XiongMai = largest white-label IPC OEM): dozens of brands, **millions** of registered devices - SEC Consult 2020 demonstrated exactly this on real devices |
| **Detection** | Almost none: traffic is persistent "legitimate" outbound to the cloud; owner gets no remote-session alert |
| **Cloud authentication** | Nonexistent: fake serial was served; spoofable presence (accepted our SN from the wrong IP); TLS with no cert validation (novel finding) |
| **Revocation** | Does not exist: nothing on the device shows "who is watching"; changing the password does not disconnect sessions |

**Verdict: CRITICAL.** The model is "security by weak secret x2": a
semi-predictable/obfuscated UID plus a password that leaks through multiple
channels. Any XM device with P2P on should be assumed **publicly accessible**
to whoever obtains the pair.

## Public scale (corroboration)

- **SEC Consult (2020)** - "XMEye P2P Cloud": ~9 million devices online on XM
  cloud, enumerable IDs, remote access demonstrated on real devices.
- **KrebsOnSecurity "P2P Woes"** - same failure class documented.
- Our own measurement: the cloud answered instantly to arbitrary serial
  queries - the infra is live and populated.

## Mitigation (applied and recommended)

**Applied on this unit (persistent on flash):**
- `Nat.NatEnable=false` + `PMS.Enable=false` + `OnlineUpgrade=false` + DDNS off
- `NetDNS`->127.0.0.1 + `resolv.conf` blackhole - kills cloud endpoint resolution
- Verified: survives real reboot, zero external connections post-boot

**Complementary:**
- Block cam egress at the router by MAC (defense against IP-literal endpoints)
- If remote app access is wanted: accept the risk consciously - there is NO
  "secure P2P" on this platform; a strong password is only a patch
- Own remote access via Tailscale/VPN (replaces remote ICSee without third-party cloud)

## Final session state

P2P re-enabled **for the proof only** (NatEnable=true + real DNS ->
registration confirmed) -> **re-locked**: NatEnable=false, resolv.conf
blackhole, Sofia restart -> verified: **zero external ESTABLISHED connections**.
To repeat the proof: `cam cfg set NetWork.Nat '{"NatEnable":true}'` +
resolv.conf 8.8.8.8 + restart, open ICSee on 4G, then revert.

---

## Addendum 2 - eznat/mydns protocol map (live probes, real vs fake serial)

Tested from an arbitrary external host, no credentials at all (raw UDP only):

| Service | Packet | Behavior | Real vs fake differential |
|---------|--------|----------|---------------------------|
| ping e803 :8765 | `12 20 e8 03` (4B) | answers `e9 03` + **our public IP+port** -> STUN-like service (NAT traversal) | n/a |
| presence ea03 :8765 | `ea 03`+serial | ack `eb 03` + variable token | **identical** - accepts nonexistent serial |
| announce f003 :8765 | `f0 03`+serial | `f1 03` + **echo of sent serial** | none - echoes any serial (lossy listener ~2/3 drop under burst) |
| srvlist f005 :8765 | `f0 05`+zeros | `f1 05` + list of 3 NatServers | count varies (2-3) - round-robin |
| mydns f405 :7999 | `f4 05`+serial | `f5 05` + assigned NatServer | **identical** - serves fake serial |
| XXEE :6510/6610/6611 | `b64(auth)+XXEE` | ports open, **silent** | none - requires device-side protocol/auth |
| TLS :6610 | handshake | never starts | channel closed to clients without creds |

**Reinforced conclusion**: the unauthenticated face is blind - no raw endpoint
distinguishes a registered serial from a nonexistent one. The "is it online?"
oracle only exists inside the authenticated XXEE session (app + XM account).
Observed rate-limit: ~2/3 drop under burst, recovers after a pause (apparent
temporary IP filter).

Bonus: `e803` returns the sender's public `IP:port` - it is the STUN
reflector the cam uses to discover its own endpoint (why P2P crosses CGNAT).
