"""Per-interface advisory ownership for independent Drone Remote ID Wi-Fi Actions.

No new system commands or privileged operations. This protects simultaneous RID
TX/RX on the same Sensor Node; it does not reserve a NIC against unrelated apps.
"""
import fcntl
import hashlib
import tempfile
from pathlib import Path

from rid_wifi_beacon_frames import validate_interface


class WiFiInterfaceLock:
    def __init__(self, interface):
        self.interface = validate_interface(interface)
        # Normalize the WiFi plugin's <base>mon monitor VIF naming convention
        # so an override cannot bypass the parent-interface lock trivially.
        canonical = self.interface[:-3] if self.interface.endswith('mon') else self.interface
        digest = hashlib.sha256(canonical.encode('ascii')).hexdigest()[:20]
        self.path = Path(tempfile.gettempdir()) / ('fissure_rid_wifi_' + digest + '.lock')
        self._file = None

    def acquire(self):
        self._file = self.path.open('a+')
        try:
            fcntl.flock(self._file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError) as exc:
            self._file.close()
            self._file = None
            raise RuntimeError('Wi-Fi adapter %s already used by another Drone Remote ID Action' % self.interface) from exc
        return self

    def release(self):
        if self._file is not None:
            try:
                fcntl.flock(self._file.fileno(), fcntl.LOCK_UN)
            finally:
                self._file.close()
                self._file = None
