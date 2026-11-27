# cam-toolkit

Clean, organized toolkit for the Xiongmai X6S-WEQ-H IP camera (XMEye/ICSee
family): persistent root access, vendor-cloud lockdown, credential recovery
and external-exposure auditing. Own hardware only.

## Layout

| Dir | What |
|-----|------|
| `access/` | Everything to reach and keep the cam: `cam` dispatcher, DVRIP probes, lockdown, alarm daemon, persistence (systemd user units), vendored exploit chain and pure-python AES |
| `wan/` | External exposure audit: UPnP/IGD, public IP/CGNAT, cam outbound conns, hairpin self-test + adversarial audit notes |
| `docs/` | Reversed internals: serial check-digit algorithm, P2P cloud severity report |

## Credentials

Nothing is hardcoded. Scripts read `~/.config/cam/creds.env`
(`chmod 600`), created from `creds.example.env` by `access/install.sh`:

```bash
CAM_IP=192.168.200.108     # cam LAN IP
CAM_USER=...               # DVRIP admin user
CAM_PASS=...               # DVRIP admin password
CAM_TOKEN=...              # token for the planted shell on :4444
```

Everything also accepts plain env vars, so
`CAM_IP=10.0.0.5 cam status` works for a different target.

## Quick start

```bash
cp creds.example.env ~/.config/cam/creds.env   # then fill it in
access/install.sh                              # symlink + keepalive service
cam status                                     # port matrix + DVRIP login + sysinfo
cam shell                                      # tokened root shell on :4444
```

## Highlights

- **Root RCE**: `ConfigImport` path traversal + `RunIperfTest` command exec
  plants busybox + a tokened shell; keepalive re-exploits ~30s after any reboot
- **Vendor-cloud lockdown**: `cam lockdown` writes `NatEnable=false`,
  `PMS=false`, `OnlineUpgrade=false`, `NetDNS=127.0.0.1` straight into the
  gzipped flash JSON (CONFIG_SET alone did not survive `killall -9 Sofia`) -
  verified zero external connections across a real reboot
- **Credential recovery**: `access/randomacc.py` turns one UDP :34569
  broadcast into the admin `user:pass` (AES-128-CBC key derived from
  serial+clock, pure-python `xm_aes.py`, zero deps)
- **Serial check digit**: `(sum[0:16]+22*s16+3*s17+25*s18-4) mod 18` base36,
  reversed from Sofia.bin - `sn_check.py` validates/forges UIDs offline

## Self-audit status

Our own planted shell was the biggest hole found (unauthenticated telnetd)
- it now requires `CAM_TOKEN`. Full findings in `wan/ADVERSARIAL_AUDIT.md`.
