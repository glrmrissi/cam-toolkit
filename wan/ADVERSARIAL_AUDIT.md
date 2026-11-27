# Adversarial audit - X6S-WEQ-H @ 192.168.200.108

**Methodology:** tested as a LAN attacker + persistence verification after a real reboot + self-audit of our own backdoors.

## Attacker premises

- **LAN**: any device on WiFi/LAN (guest, compromised IoT, malware on another host).
- **WAN**: anyone on the internet (via port-forward, vendor P2P, or IPv6).
- **Vendor**: Xiongmai/cloud - can push config/firmware through its channels.

## Results

| # | Vector | Test | Result | Status |
|---|--------|------|--------|--------|
| 1 | **Our telnetd :4444** | connect without credential | **was instant root for any LAN peer** | **FIXED** - replaced by `nc -lk + camsh` (token); wrong/blank closes silently |
| 2 | Vendor cloud outbound | `/proc/net/tcp` after boot | **zero external conns** (before: :6510 + swarm :8186/:443/:8386/:6615) | VERIFIED after real reboot |
| 3 | Lockdown persistence | full reboot (not just Sofia restart) | `NatEnable=false`, `PMS=false`, `OnlineUpgrade=false`, `NetDNS->127.0.0.1`, `resolv.conf` blackhole - **all held** | VERIFIED |
| 4 | Our persistence | shell dies -> watchdog re-exploits | re-exploited **2x** (reboot + manual kill), ~40s downtime | VERIFIED |
| 5 | `resetpwd.cgi` :80/:8899 | `GetDevInfo` no auth | **SerialNo leaks pre-auth** + recovery chain (password rewrite without credential) | OPEN - firmware, no patch |
| 6 | ONVIF pre-auth :8899 | 4 endpoints tested | only `GetSystemDateAndTime` (200) - date/uptime | low residual |
| 7 | DVRIP msgid 1010 | no auth | leaks RSA 1024 pubkey + unencrypted msgid map | low residual (by design) |
| 8 | ONVIF boot-race | - | ~1s window after boot creates ghost `admin:blank` | OPEN - hard to time |
| 9 | Admin credential | - | factory RandomPwd, 6 chars, leaks via RandomAcc (latent) and `/var/NetIPTokenInfo` | OPEN - rotating changes app |
| 10 | WiFi PSK | - | weak WPA2 PSK (prefix + 6 digits) - brute-forceable -> LAN entry | OPEN - change on router |
| 11 | Manual router port-forward | - | not auditable from here (router silent on SSDP); hairpin closed | **PENDING - check router UI** |
| 12 | IPSEARCH/RandomAcc :34569 | real request, 2x | no response (CIPSearch inactive) | latent - leaked before |
| 13 | RTSP/webcapture no creds | 401 both | auth enforced | OK |
| 14 | Full 65535 tcp scan | - | only 80/554/8899/34567/4444 - **nothing hidden** | OK |
| 15 | Cam default route | `/proc/net/route` | exists - L3 outbound OK; mitigated by DNS blackhole + P2P off | residual - IP-literal conn still possible |

## Findings fixed in this audit

### F1 - Our own backdoor was the biggest hole (CRITICAL -> FIXED)

The `telnetd :4444` planted by keepalive **had no authentication** - any LAN
device got instant root on the cam. Worse than `resetpwd.cgi` (which needs a
chain). Fix: `nc -lk -e /var/tmp/camsh` - wrapper reads a token, closes
silently on wrong/timeout. Tested: wrong token/timeout -> connection dies;
correct -> `uid=0(root)`. `keepalive.py`, `shell.py` and the `cam` dispatcher
updated.

### F2 - Lockdown confirmed against the hardest test (real reboot)

The open question was whether the `Json/NetWork` patch (gzip, jffs2) would
survive a power cycle - a `killall -9 Sofia` alone does not prove it. **Real
reboot executed**: all patches persisted, `resolv.conf` regenerated clean
(127.0.0.1 only), zero external connections 163s after boot. Default route
returned (normal - DHCP), but with no DNS + P2P off nothing resolves the
vendor endpoint.

## Accepted residual (not fixable without firmware change/scope)

- **`resetpwd.cgi`**: pre-auth password rewrite - any LAN peer can take the cam (root is trivial via other vectors anyway). Real mitigation: put the cam on an isolated VLAN/SSID.
- **Weak passwords** (admin + WiFi PSK): rotating the admin password breaks the app; changing WiFi PSK is a router action - recommended regardless.
- **ONVIF boot-race**: ~1s window, impractical to time from outside.
- **IP-literal outbound**: if the vendor pushes an endpoint by IP (bypassing the DNS blackhole), it still connects - mitigate at the router (block cam egress by MAC/IP).

## Verdict

- **WAN**: closed - no port-forward, no UPnP, P2P dead and persisted.
- **LAN**: real surface = `resetpwd.cgi` + weak cred + boot-race. Our own backdoor (the biggest hole) was closed in this audit.
- **Recommendation 1**: check port-forwards in the router UI (the only WAN vector not falsifiable from here).
- **Recommendation 2**: change the WiFi PSK; if possible, a separate SSID/VLAN for the cam.
- **Recommendation 3**: block cam egress at the router by MAC - defense in depth against IP-literal calls.

---

# Round 2 - (post serial RE + new scripts)

| # | Item | Result | Status |
|---|------|--------|--------|
| R1 | Shell :4444 (token gate) | OK->runs commands; wrong->RST; no token->closes | VERIFIED - F1 stays closed |
| R2 | External conns post-relock | 0 ESTABLISHED; resolv.conf=127.0.0.1 | VERIFIED |
| R3 | Full 65535 tcp scan | 80/554/8899/34567/4444 - identical | OK |
| R4 | **Toolkit creds in cleartext** | admin/hash/pass plaintext in ~10 scripts (`access/*.py`, `cam`) - repo/disk leak = full cam handover | FIXED - moved to `~/.config/cam/creds.env` chmod 600 |
| R5 | **camsh token hardcoded** | token in keepalive.py+shell.py - repo reader gets the shell. LAN-only (requires being on the network), acceptable for hobby | FIXED - same creds.env as R4 |
| R6 | **TokenUpload.uploadToken** | base64 32B in `Json/Dev` on flash - the cam's cloud registration token; abusable if the backend accepts it (upload/report). Useful life post-lockdown: questionable | OPEN - evaluate wiping from flash |
| R7 | **Programmable serial via uboot** | factory `xm_serial` uboot command + `get_armboot_para` reads ID - anyone with UART/uboot changes the device identity (UID spoof) | physical - low |
| R8 | SN check-digit broken | `(sum[0:16]+22*s16+3*s17+25*s18-4) mod 18` base36 verified - XM UIDs forgeable/verifiable offline (sn_check.py) | published - docs/SN_ALGORITHM.md |
| R9 | Keepalive liveness = TCP-connect | detects listener but not a functional shell - false positive possible if camsh corrupts | minor - improvement: probe with token |
| R10 | Our artifacts on the cam | `/var/tmp/bb`, `camsh`, `camsh.log`, bb0-17, `iperf` script - RAM-only, gone on reboot + replanted; only config remains in jffs2 | residual - light forensics |

**Delta vs round 1:** the biggest hole (unauthenticated shell) stays fixed and verified; lockdown survived reboot + temporary reopening. New items are **our own hygiene** (cleartext creds/token in the repo - R4/R5, the recommended action, now fixed) and **device identity** (R6/R7/R8 - the UID/SN surface).
