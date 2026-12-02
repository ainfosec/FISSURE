#!/usr/bin/env python3
"""dump3411 BLE-only bridge: decoded observation JSONL to the FISSURE parent.

Runs under a Python >=3.10 interpreter independent from FISSURE's interpreter.
Only opens the chosen BlueZ controller. No Wi-Fi adapter changes, systemd,
TAK, web server or external network listener.

Dependencies are imported from an operator-installed dump3411 checkout, under
MIT license; upstream is NOT bundled or modified by this FISSURE plugin.
"""
import argparse
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

M_TO_FT = 3.28084
MPS_TO_KT = 1.943844


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def feed_row_to_observation(row, adapter):
    """Convert the upstream dump3411 feed fields to FISSURE SI observations."""
    if not isinstance(row, dict) or not isinstance(row.get('id'), str) or not row['id'].strip():
        return None
    src = row.get('rid_source', 'ble')
    if src not in ('ble', 'ble5'):
        return None
    op = row.get('operator') or {}
    if not isinstance(op, dict):
        op = {}
    return {
        'schema': 'fissure.rid.decoded_observation.v1',
        'simulated': False, 'replayed': False, 'capture_origin': 'live',
        'timestamp_utc': utc_now(),
        'transport': 'ble_extended' if src == 'ble5' else 'ble_legacy',
        'source': 'dump3411_ble_live',
        'drone': {
            'uas_id': row['id'].strip(), 'id_type': str(row.get('id_type') or 'unknown'),
            'latitude': row.get('lat'), 'longitude': row.get('lon'),
            'altitude_m': row.get('alt_geom_ft') / M_TO_FT if isinstance(row.get('alt_geom_ft'), (float, int)) else None,
            'speed_mps': row.get('gs') / MPS_TO_KT if isinstance(row.get('gs'), (float, int)) else None,
            'heading_deg': row.get('track'),
            'operator_latitude': op.get('lat'), 'operator_longitude': op.get('lon'),
        },
        'radio': {'rssi_dbm': row.get('rssi'), 'adapter': adapter},
    }


def output_event(value):
    sys.stdout.write(json.dumps(value, separators=(',', ':'), allow_nan=False) + '\n')
    sys.stdout.flush()


async def run_ble(adapter, checkout):
    if not checkout.is_dir() or not (checkout / 'ble_feeder.py').is_file() or not (checkout / 'tracker.py').is_file():
        raise RuntimeError('dump3411 source checkout missing (expected ble_feeder.py and tracker.py): %s' % checkout)
    # Import ONLY the BLE portion of dump3411: never import its Wi-Fi orchestration.
    sys.path.insert(0, str(checkout))
    from ble_feeder import BLEFeeder
    from tracker import Tracker
    from bleak import BleakScanner

    queue = asyncio.Queue(maxsize=1024)
    dropped = 0

    def changed(_uas_id, row):
        nonlocal dropped
        observation = feed_row_to_observation(row, adapter)
        if observation is None:
            return
        if queue.full():
            dropped += 1
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        queue.put_nowait(observation)

    tracker = Tracker(on_change=changed)
    feeder = BLEFeeder(adapter=adapter, tracker=tracker, verbose=False)
    # The generic discovery filter also exposes non-discoverable Remote ID
    # broadcasters (which may omit BLE discoverable flags). Do not filter on
    # a particular transmitter address. DuplicateData keeps live updates
    # flowing when service data is unchanged. Scan only the chosen adapter.
    scanner = BleakScanner(
        detection_callback=feeder.on_advertisement,
        bluez={
            'adapter': adapter,
            'filters': {
                'Transport': 'le',
                'Pattern': '',
                'DuplicateData': True,
            },
        },
    )
    async with scanner:
        output_event({'kind': 'ready', 'adapter': adapter})
        while True:
            observation = await queue.get()
            output_event({'kind': 'observation', 'observation': observation})
            if dropped and dropped % 100 == 0:
                sys.stderr.write('RID BLE bridge dropped %d queued observations\n' % dropped)
                sys.stderr.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(description='FISSURE Bluetooth Remote ID receiver bridge (BLE only)')
    parser.add_argument('--adapter', default='hci0')
    parser.add_argument('--dump3411-dir', required=True)
    parser.add_argument('--check', action='store_true', help='Verify BLE dependencies without using radio')
    args = parser.parse_args(argv)
    path = Path(args.dump3411_dir).expanduser()
    if not path.is_dir() or not (path / 'ble_feeder.py').is_file() or not (path / 'tracker.py').is_file():
        parser.error('dump3411 source checkout missing at %s' % path)
    if sys.version_info < (3, 10):
        parser.error('dump3411 BLE backend requires Python 3.10 or newer; use the Ubuntu 24.04 Python or a plugin-specific runtime')
    if args.check:
        sys.path.insert(0, str(path))
        import bleak
        from ble_feeder import BLEFeeder
        from tracker import Tracker
        output_event({'kind': 'check', 'python': sys.version.split()[0], 'bleak': getattr(bleak, '__version__', 'present'),
                      'dump3411': str(path), 'adapter': args.adapter})
        return 0
    if not args.adapter.startswith('hci') or not args.adapter[3:].isdigit():
        parser.error('adapter must be a BlueZ controller such as hci0')
    try:
        asyncio.run(run_ble(args.adapter, path))
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        sys.stderr.write('%s: %s\n' % (type(exc).__name__, exc))
        sys.stderr.flush()
        return 1


if __name__ == '__main__':
    sys.exit(main())
