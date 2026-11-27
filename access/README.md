# access/ - persistent access toolkit for the X6S-WEQ-H

Single entry point: **`cam`** (bash dispatcher). Credentials come from
`~/.config/cam/creds.env` (see `../creds.example.env`), never hardcoded.

Self-contained: `access/exploit/` and `access/firmware/` are vendored copies
of the required artifacts, the toolkit works offline.

## Commands

| Command | What it does |
|---------|--------------|
| `cam status` | Port matrix (80/554/8899/34567/34569/4444/12901) + DVRIP login + sysinfo |
| `cam shell` | Root shell :4444 - nc -lk + tokened camsh (was unauthenticated telnetd) |
| `cam watchdog` | Runs `exploit/keepalive.py` - re-exploits the cam after every reboot |
| `cam snapshot [f]` | JPEG via NET_SNAP (msgid 1560) -> `snapshot.jpg` |
| `cam stream [--play]` | RTSP URLs / opens mpv low-latency |
| `cam run "cmd"` | Root RCE via ConfigImport+RunIperfTest |
| `cam ptz <dir>` | Moves the camera (left/right/up/down/stop) |
| `cam creds` | Where credentials live + recovery paths |
| `cam reboot` | Reboot via RCE |
| `cam lockdown` | **Kills vendor cloud in flash** (P2P/PMS/upgrade/DDNS residue + DNS blackhole), `--undo` reverts |
| `cam alarm` | Daemon: human/motion event -> snapshot + mp4 clip + notify-send -> `rec/` |
| `cam relay` | TCP forwards for remote access via VPN (`:8554`->RTSP, `:8080`->HTTP) |
| `cam cfg <sec>` | DVRIP config get/set (ex: `cam cfg get NetWork.Nat`) |

## Always-on access (persistence)

1. `access/install.sh` - symlinks `cam` into `~/.local/bin` + the
   `cam-keepalive.service` (systemd --user, `Restart=always`) and creates
   `~/.config/cam/creds.env` from the template (chmod 600).
2. The service runs `exploit/keepalive.py`: polls :4444 every 15s; if down and
   the cam is alive -> re-runs the ConfigImport traversal chain + bb_arm upload
   + nc -lk + camsh (tokened shell). ~30s after any reboot the shell is back.
3. Optional: `sudo loginctl enable-linger $USER` -> watchdog starts at boot
   without a login.

## Credential recovery (if the password changes / cam resets)

- **`access/randomacc.py`** - 1 UDP packet :34569 -> decrypts `RandomAcc`
  (AES-128-CBC, key from serial+timestamp) -> `user:password` admin in <1s.
  Zero deps (pure-python AES in `xm_aes.py`).
- **`/var/NetIPTokenInfo`** (RCE) - RandomPwd in plaintext.
- **resetpwd.cgi** (:80/:8899) - pre-auth recovery on the LAN.
- **ONVIF boot-race** - `admin:`blank for ~1s after boot on :8899.

## Own remote access (no vendor cloud)

With vendor cloud dead (`cam lockdown`), watching the cam remotely = mesh VPN
on the host:

```bash
sudo pacman -S tailscale && sudo systemctl enable --now tailscaled
tailscale up                                   # authenticate
cam relay --bind $(tailscale ip -4)            # exposes :8554 only on the VPN
# on the phone (tailscale + VLC): rtsp://<tailscale-ip>:8554/live/ch00_0
```

No-VPN alternative: `ssh -R 8554:localhost:8554 user@vps` + local relay.

## Files

- `cam` - bash dispatcher
- `cam_env.py` - credential loader (~/.config/cam/creds.env + env vars)
- `cam_status.py`, `cam_snapshot.py`, `cam_ptz.py` - DVRIP probes/actions
- `cam_config.py` - section get/set (merge: GET->patch->SET)
- `cam_lockdown.py` - flash-level lockdown (Json gzip + resolv.conf + DisableXmServerConn)
- `cam_alarmd.py` - event daemon 1504 -> rec/
- `cam_relay.py` - TCP forwarder for VPN
- `xm_aes.py` - pure-python AES-128 decrypt (self-test: `python3 xm_aes.py`)
- `randomacc.py` - recovery via IPSEARCH
- `cam_watchdog.sh` + `cam-keepalive.service` + `install.sh` - persistence
- `exploit/` - vendored: dvrip.py, keepalive.py, run_cmd.py, shell.py
- `firmware/bb_arm` - static ARM busybox planted on the cam by the exploit
