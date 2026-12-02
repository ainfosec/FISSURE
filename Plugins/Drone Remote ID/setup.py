#!/usr/bin/env python3
"""Explicit, non-invasive plugin dependency checks and helper preservation.

Does not build or install the upstream OpenDroneID library. Never alters
Python, system paths, GNU Radio, or shared libraries.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
LOCAL = ROOT / "scripts" / "rid_odid_decode"
PERSISTENT = Path.home() / ".local" / "share" / "fissure" / "drone_remote_id" / "bin" / "rid_odid_decode"


def check():
    helper = PERSISTENT if PERSISTENT.is_file() else LOCAL
    print("Drone Remote ID: Python 3.8-compatible replay and live Wi-Fi capture need no new Python packages.")
    print("Live Wi-Fi tools: iw=%s, ip=%s, sudo=%s, airodump-ng=%s, pkill=%s" % (
        shutil.which("iw") or "[missing]", shutil.which("ip") or "[missing]",
        shutil.which("sudo") or "[missing]", shutil.which("airodump-ng") or "[missing]",
        shutil.which("pkill") or "[missing]"))
    print("Persistent C decoder:", PERSISTENT, "[present]" if PERSISTENT.is_file() else "[absent]")
    print("Plugin-local C decoder:", LOCAL, "[present]" if LOCAL.is_file() else "[absent]")
    if not helper.is_file():
        print("Wi-Fi PCAP replay requires rid_odid_decode compiled against OpenDroneID Core C.")
        print("See installation_notes.txt; Simulate and Observation Replay remain usable.")
    elif not os.access(str(helper), os.X_OK):
        print("WARNING: Decoder exists but lacks executable permission:", helper)
    else:
        try:
            proc = subprocess.run([str(helper)], input=b"", capture_output=True, timeout=3)
            if proc.returncode:
                print("WARNING: Decoder could not start (check libopendroneid.so):")
                print(proc.stderr.decode("utf-8", "replace").strip()[:500])
            else:
                print("Decoder executable launched successfully (no protocol decoding tested).")
        except (OSError, subprocess.TimeoutExpired) as exc:
            print("WARNING: Decoder self-launch failed:", exc)
    ble_python = Path.home() / ".local" / "share" / "fissure" / "drone_remote_id" / "venv" / "bin" / "python"
    dump3411 = Path.home() / ".local" / "share" / "fissure" / "drone_remote_id" / "dump3411"
    print("BLE Python:", ble_python, "[present]" if ble_python.is_file() else "[not installed]")
    print("dump3411 source:", dump3411, "[present]" if (dump3411 / "ble_feeder.py").is_file() else "[not installed]")
    print("Bluetooth receive needs BlueZ, Bleak and a compatible hciX controller (requires compatible Python runtime).")
    return 0


def install():
    if PERSISTENT.is_file():
        print("Persistent decoder already exists; leaving it unchanged:", PERSISTENT)
        return check()
    if not LOCAL.is_file():
        print("No compiled decoder to preserve. Build rid_odid_decode using installation_notes.txt first.")
        return 0
    PERSISTENT.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(str(LOCAL), str(PERSISTENT))
    PERSISTENT.chmod(PERSISTENT.stat().st_mode | 0o111)
    print("Preserved compiled decoder across future plugin ZIP replacements:", PERSISTENT)
    return check()


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"check", "install", "cleanup"}:
        print("Usage: setup.py {check|install|cleanup}")
        return 2
    if sys.argv[1] == "check":
        return check()
    if sys.argv[1] == "install":
        return install()
    print("Cleanup does not delete the persistent native decoder. Remove it manually if desired:", PERSISTENT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
