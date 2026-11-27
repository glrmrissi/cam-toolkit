import os
from pathlib import Path

_env = Path.home() / ".config" / "cam" / "creds.env"
if _env.exists():
    for line in _env.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

CAM_IP = os.environ.get("CAM_IP", "192.168.200.108")
USER = os.environ.get("CAM_USER", "admin")
PASS = os.environ.get("CAM_PASS", "")
HASH = os.environ.get("CAM_HASH") or PASS
TOKEN = os.environ.get("CAM_TOKEN", "")
