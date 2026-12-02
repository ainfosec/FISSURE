"""Read-only, per-Action dependency and interface checks on the executing node."""
import asyncio
import os
from pathlib import Path
import shutil
import socket

from rid_wifi_beacon_frames import validate_interface


def require_wifi_interface(value):
    if not str(value or '').strip():
        raise ValueError('No Wi-Fi interface selected. Configure a default 802.11x Adapter on this Sensor Node or enter its interface name in the Action.')
    interface = validate_interface(value)
    try:
        socket.if_nametoindex(interface)
    except OSError as exc:
        raise FileNotFoundError('Wi-Fi interface %s does not exist on this Sensor Node. Check the adapter connection and configured interface (iw dev).' % interface) from exc
    return interface


def require_tools(*names):
    missing = [name for name in names if not shutil.which(name)]
    if missing:
        raise FileNotFoundError('Missing required Sensor Node tools: %s. Run the FISSURE installer.' % ', '.join(missing))


async def check_decoder(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError('Remote ID decoder missing at %s. Install Drone Remote ID dependencies on this Sensor Node.' % path)
    if not os.access(str(path), os.X_OK):
        raise PermissionError('Remote ID decoder is not executable: %s' % path)
    try:
        proc = await asyncio.create_subprocess_exec(str(path), stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except OSError as exc:
        raise RuntimeError('Remote ID decoder could not launch: %s: %s' % (path, exc)) from exc
    try:
        _, err = await asyncio.wait_for(proc.communicate(b''), timeout=3)
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=1)
            except asyncio.TimeoutError:
                pass
        if isinstance(exc, asyncio.TimeoutError):
            raise RuntimeError("Remote ID decoder startup timed out: %s" % path) from exc
        raise
    if proc.returncode != 0:
        raise RuntimeError('Remote ID decoder could not start (exit %s): %s. Check OpenDroneID Core C installation.' % (proc.returncode, err.decode('utf-8', 'replace').strip()[-500:]))
