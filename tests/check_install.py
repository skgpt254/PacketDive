"""Build and exercise a wheel in the active CI environment."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        pip = [sys.executable, "-m", "pip"]
        subprocess.run([*pip, "wheel", "--no-deps", str(ROOT), "-w", tmp], check=True, cwd=work)
        wheel, = work.glob("*.whl")
        subprocess.run([*pip, "install", "--no-deps", str(wheel)], check=True, cwd=work)
        subprocess.run([sys.executable, str(ROOT / "examples/make_sample.py")], check=True, cwd=work)
        subprocess.run(["packetdive", "--read", "sample.pcap", "--case-dir", "case"], check=True, cwd=work)
        summary = json.loads((work / "case/summary.json").read_text())
        assert summary["events_by_type"] == {"DNS": 1}


if __name__ == "__main__":
    main()
