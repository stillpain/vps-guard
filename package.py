"""Build the portable installer from the current checkout using only Python 3."""
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
FILES = ("install.sh", "vpsguard.py", "guard.py", "firewall.py", "vpsguard.service",
         "bot.py", "fleet.py", "audit.py", "vpsguard-bot.service")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build():
    version = re.search(r"^version=(v[\d.]+)$", (ROOT / "install.sh").read_text(encoding="utf8"), re.M)[1]
    checks = "".join(f"{sha256(ROOT/name)}  {name}\n" for name in FILES)
    manifest = ROOT / "SHA256SUMS"
    if "--refresh" in sys.argv:
        manifest.write_bytes(checks.encode())
    if manifest.read_bytes() != checks.encode():
        raise SystemExit("SHA256SUMS mismatch. Review changes before running package.py --refresh.")
    output = ROOT / "dist"
    output.mkdir(exist_ok=True)
    artifact = output / f"vps-guard-{version}.sh"
    with artifact.open("wb") as f:
        f.write(b"""#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ $EUID != 0 ]]; then echo 'Use sudo bash to install VPS Guard'; exit 1; fi
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
""")
        for name in (*FILES, "SHA256SUMS"):
            body = (ROOT/name).read_bytes()
            assert b"\r" not in body and body.endswith(b"\n") and b"__VPSGUARD_END__" not in body
            f.write(f"""cat > "$dir/{name}" <<'__VPSGUARD_END__'\n""".encode())
            f.write(body)
            f.write(b"__VPSGUARD_END__\n")
        f.write(b'bash "$dir/install.sh" --local\n')
    checksum = f"{sha256(artifact)}  {artifact.name}\n"
    (output / (artifact.name + ".sha256")).write_bytes(checksum.encode())
    print(checksum, end="")


if __name__ == "__main__":
    build()
