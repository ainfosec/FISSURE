"""FISSURE Drone Remote ID Actions: synthetic tests, protocol replay, live Wi-Fi."""
from typing import Any, Dict

from fissure.Sensor_Node.SensorNode import SensorNode

PLUGIN_NAME = "Drone Remote ID"

# The following first two Actions process explicit synthetic observations only.
ACTION_TAGS = {
    "rid_observation_replay": ["All", "Drone Remote ID", "protocol.aviation", "tactical.detection"],
    "rid_simulate": ["All", "Drone Remote ID", "protocol.aviation", "tactical.detection"],
}

rid_observation_replay_schema = {"params": [
    {"name": "source_file", "label": "JSONL File", "type": "string", "default": "",
     "description": "Node-local file containing FISSURE synthetic Remote ID observations. Not PCAP or raw IQ."},
    {"name": "replay_interval_s", "label": "Replay Gap (s)", "type": "number", "default": 0.25,
     "decimals": 2, "min": 0, "max": 30, "step": 0.25,
     "description": "Delay between observations. Zero processes as quickly as possible; Tactical reporting stays rate-limited."},
    {"name": "max_observations", "label": "Maximum Records", "type": "integer", "default": 5000,
     "min": 1, "max": 100000, "step": 1,
     "description": "Maximum input records to process before completing."},
    {"name": "emit_targets", "label": "Update Targets", "type": "string", "default": "true",
     "options": ["true", "false"],
     "description": "Publish clearly marked simulated drone Targets with reported coordinates."},
    {"name": "save_artifact", "label": "Save Artifact", "type": "string", "default": "true",
     "options": ["true", "false"],
     "description": "Register a summary, observations, and metadata in FISSURE Artifacts."},
]}


async def rid_observation_replay(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    await component.run_plugin_operation(component, PLUGIN_NAME, "rid_observation_replay.py", dict(parameters or {}), node_uid)


rid_simulate_schema = {"params": [
    {"name": "drone_count", "label": "Simulated Drones", "type": "integer", "default": 2,
     "min": 1, "max": 10, "step": 1},
    {"name": "position_updates", "label": "Updates / Drone", "type": "integer", "default": 20,
     "min": 1, "max": 500, "step": 1},
    {"name": "interval_s", "label": "Update Gap (s)", "type": "number", "default": 0.5,
     "min": 0.1, "max": 30, "step": 0.1, "decimals": 1},
    {"name": "base_latitude", "label": "Start Latitude (°)", "type": "number", "default": 40.722,
     "min": -89, "max": 89, "decimals": 6},
    {"name": "base_longitude", "label": "Start Longitude (°)", "type": "number", "default": -74.020,
     "min": -179, "max": 179, "decimals": 6},
    {"name": "emit_targets", "label": "Update Targets", "type": "string", "default": "true",
     "options": ["true", "false"]},
    {"name": "save_artifact", "label": "Save Artifact", "type": "string", "default": "true",
     "options": ["true", "false"]},
]}


async def rid_simulate(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    await component.run_plugin_operation(component, PLUGIN_NAME, "rid_simulate.py", dict(parameters or {}), node_uid)


# Offline protocol replay. No configured radio required.
ACTION_TAGS["rid_wifi_pcap_replay"] = ["All", "Drone Remote ID", "protocol.aviation", "tactical.detection"]
rid_wifi_pcap_replay_schema = {"params": [
    {"name": "pcap_file", "label": "Wi-Fi PCAP/PCAPNG File", "type": "string", "default": "",
     "description": "PCAP or PCAPNG with 802.11 Wi-Fi Beacon Remote ID packets; node-local absolute path."},
    {"name": "decoder_path", "label": "Decoder Executable", "type": "string", "default": "",
     "description": "Optional decoder executable on the Sensor Node; blank checks persistent user installation, then plugin scripts."},
    {"name": "capture_origin", "label": "Capture Origin", "type": "string", "default": "test",
     "options": ["test", "recorded"],
     "description": "Use test for synthetic or uncertain PCAPs (SIM labels); recorded only for actual RF captures."},
    {"name": "replay_interval_s", "label": "Replay Gap (s)", "type": "number", "default": 0.25,
     "min": 0, "max": 10, "decimals": 2, "step": 0.25},
    {"name": "max_packets", "label": "Max Packets", "type": "integer", "default": 5000,
     "min": 1, "max": 100000, "step": 1},
    {"name": "emit_targets", "label": "Update Targets", "type": "string", "default": "true",
     "options": ["true", "false"]},
    {"name": "save_artifact", "label": "Save Artifact", "type": "string", "default": "true",
     "options": ["true", "false"]},
]}


async def rid_wifi_pcap_replay(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    await component.run_plugin_operation(component, PLUGIN_NAME, "rid_wifi_pcap_replay.py", dict(parameters or {}), node_uid)


# Live capture requires a configured 802.11x Adapter, not an SDR.
# Runtime acquisition is entirely plugin-owned; the action is only a thin wrapper.
ACTION_TAGS["rid_wifi_beacon_receive"] = ["All", "Drone Remote ID", "protocol.aviation", "tactical.detection"]
ACTION_HARDWARE = {"rid_wifi_beacon_receive": ["802.11x Adapter"]}
rid_wifi_beacon_receive_schema = {"params": [
    {"name": "wifi_interface", "label": "Wi-Fi Interface (blank = Node default)", "type": "string", "default": "",
     "description": "Defaults to the Sensor Node configured Wi-Fi adapter; monitor mode is managed automatically."},
    {"name": "wifi_channels", "label": "Wi-Fi Channel(s)", "type": "string", "default": "6",
     "description": "Use a single channel for the first hardware test (default 6). Multiple channels (e.g. 1,6,11) enable hopping after validation."},
    {"name": "duration_s", "label": "Duration (s, 0=Continuous)", "type": "number", "default": 15,
     "decimals": 0, "min": 0, "max": 86400, "step": 10},
    {"name": "max_packets", "label": "Max Beacon Packets (0=Unlimited)", "type": "integer", "default": 0,
     "min": 0, "max": 1000000, "step": 1000},
    {"name": "decoder_path", "label": "Decoder Executable", "type": "string", "default": "",
     "description": "Blank uses the persistent OpenDroneID C helper on this Sensor Node."},
    {"name": "emit_targets", "label": "Update Targets", "type": "string", "default": "true",
     "options": ["true", "false"]},
    {"name": "save_artifact", "label": "Save Artifact", "type": "string", "default": "true",
     "options": ["true", "false"]},
]}


async def rid_wifi_beacon_receive(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    op_params = dict(parameters or {})
    if not str(op_params.get("wifi_interface") or "").strip():
        from fissure.utils.hardware import get_default_wifi_interface
        op_params["wifi_interface"] = get_default_wifi_interface(
            getattr(component, "settings_dict", {}) or {})
    await component.run_plugin_operation(component, PLUGIN_NAME, "rid_wifi_beacon_receive.py", op_params, node_uid)


# Independent Wi-Fi Beacon injection; uses only the configured Wi-Fi adapter.
ACTION_TAGS['rid_wifi_beacon_transmit'] = ['All', 'Drone Remote ID', 'protocol.aviation', 'wifi.tx']
ACTION_HARDWARE['rid_wifi_beacon_transmit'] = ['802.11x Adapter']
rid_wifi_beacon_transmit_schema = {'params': [
    {'name': 'wifi_interface', 'label': 'Wi-Fi TX Interface (blank = Node default)',
     'type': 'string', 'default': '',
     'description': 'Override with the second configured adapter. Must differ from Wi-Fi Receive.'},
    {'name': 'wifi_channel', 'label': 'Wi-Fi Channel', 'type': 'integer', 'default': 6,
     'min': 1, 'max': 11, 'step': 1,
     'description': 'Fixed 2.4 GHz Wi-Fi channel. Match the receiving adapter.'},
    {'name': 'uas_id', 'label': 'Synthetic Drone ID', 'type': 'string', 'default': 'SIM-FISSURE-01',
     'description': 'ASCII test identifier starting SIM; max 20 characters.'},
    {'name': 'include_location', 'label': 'Transmit Location/Vector', 'type': 'string',
     'default': 'true', 'options': ['true', 'false'],
     'description': 'Default true: include Basic ID and synthetic position/velocity in each Wi-Fi Beacon. Disable only for Basic-ID-only tests.'},
    {'name': 'latitude', 'label': 'Synthetic Latitude (deg)', 'type': 'number',
     'default': 40.722, 'min': -90, 'max': 90, 'decimals': 6, 'step': 0.001},
    {'name': 'longitude', 'label': 'Synthetic Longitude (deg)', 'type': 'number',
     'default': -74.020, 'min': -180, 'max': 180, 'decimals': 6, 'step': 0.001},
    {'name': 'altitude_m', 'label': 'Geodetic Altitude (m)', 'type': 'number',
     'default': 35, 'min': -999, 'max': 10000, 'decimals': 1, 'step': 1},
    {'name': 'speed_mps', 'label': 'Ground Speed (m/s)', 'type': 'number',
     'default': 4, 'min': 0, 'max': 254, 'decimals': 2, 'step': 0.25},
    {'name': 'heading_deg', 'label': 'Heading (deg)', 'type': 'number',
     'default': 90, 'min': 0, 'max': 360, 'decimals': 1, 'step': 1},
    {'name': 'trajectory_mode', 'label': 'Trajectory Mode', 'type': 'string',
     'default': 'static', 'options': ['static', 'straight', 'circle', 'waypoints'],
     'description': 'Static location by default; moving modes update the transmitted position with elapsed time.'},
    {'name': 'circle_radius_m', 'label': 'Circle Radius (m)', 'type': 'number',
     'default': 60, 'min': 5, 'max': 10000, 'decimals': 0, 'step': 5,
     'description': 'In Circle mode, initial latitude/longitude are the center; flight starts north, clockwise.'},
    {'name': 'waypoints', 'label': 'Waypoints (lat,lon[,alt];...)', 'type': 'string',
     'default': '', 'description': 'Semicolon-separated destination waypoints. Motion stops at last waypoint.'},
    {'name': 'interval_s', 'label': 'Beacon Interval (s)', 'type': 'number', 'default': 1.0,
     'min': 0.1, 'max': 60, 'step': 0.1, 'decimals': 2},
    {'name': 'duration_s', 'label': 'Duration (s, 0=Until Stop)', 'type': 'number',
     'default': 30, 'min': 0, 'max': 86400, 'step': 5, 'decimals': 0},
    {'name': 'count', 'label': 'Max Beacons (0=Unlimited)', 'type': 'integer',
     'default': 0, 'min': 0, 'max': 100000, 'step': 1},
]}


async def rid_wifi_beacon_transmit(component: SensorNode, parameters: Dict[str, Any], node_uid: str = '') -> None:
    op_params = dict(parameters or {})
    if not str(op_params.get('wifi_interface') or '').strip():
        from fissure.utils.hardware import get_default_wifi_interface
        op_params['wifi_interface'] = get_default_wifi_interface(
            getattr(component, 'settings_dict', {}) or {})
    await component.run_plugin_operation(component, PLUGIN_NAME, 'rid_wifi_beacon_transmit.py', op_params, node_uid)


# Built-in and USB Bluetooth controllers are represented by Computer until
# FISSURE exposes a dedicated Bluetooth Controller hardware type.
ACTION_TAGS["rid_bluetooth_receive"] = ["All", "Drone Remote ID", "protocol.aviation", "tactical.detection"]
ACTION_HARDWARE["rid_bluetooth_receive"] = ["Computer"]
rid_bluetooth_receive_schema = {"params": [
    {"name": "adapter", "label": "Bluetooth Controller", "type": "string", "default": "hci0",
     "description": "Linux BlueZ controller, e.g. hci0 or hci1. Check bluetoothctl list or hciconfig -a."},
    {"name": "duration_s", "label": "Duration (s, 0=Continuous)", "type": "number",
     "default": 15, "decimals": 0, "min": 0, "max": 86400, "step": 10},
    {"name": "max_observations", "label": "Max Observations (0=Unlimited)", "type": "integer",
     "default": 0, "min": 0, "max": 1000000, "step": 1000},
    {"name": "ble_python", "label": "BLE Python (blank = Auto)", "type": "string", "default": "",
     "description": "Optional Python 3.10+ interpreter on Sensor Node; default is plugin venv then /usr/bin/python3."},
    {"name": "dump3411_dir", "label": "dump3411 Directory (blank = Auto)", "type": "string", "default": "",
     "description": "Optional installed dump3411 source path; default is ~/.local/share/fissure/drone_remote_id/dump3411."},
    {"name": "emit_targets", "label": "Update Targets", "type": "string", "default": "true",
     "options": ["true", "false"]},
    {"name": "save_artifact", "label": "Save Artifact", "type": "string", "default": "true",
     "options": ["true", "false"]},
]}


async def rid_bluetooth_receive(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    await component.run_plugin_operation(component, PLUGIN_NAME, "rid_bluetooth_receive.py", dict(parameters or {}), node_uid)


# Offline IQ stimulus for future B210/HackRF lab TX and controlled loopback.
# No hardware filter: this Action synthesizes samples but never transmits RF.
ACTION_TAGS['rid_bluetooth_le_iq_generate'] = ['All', 'Drone Remote ID', 'protocol.aviation', 'signal.iq']
rid_bluetooth_le_iq_generate_schema = {'params': [
    {'name': 'uas_id', 'label': 'Synthetic Drone ID', 'type': 'string',
     'default': 'SIM-FISSURE-01',
     'description': 'ASCII 1-20 characters, must start with SIM. No genuine serial IDs.'},
    {'name': 'ble_channel', 'label': 'BLE Advertising Channel', 'type': 'string',
     'default': '38', 'options': ['37', '38', '39'],
     'description': '37=2402 MHz, 38=2426 MHz, 39=2480 MHz.'},
    {'name': 'frames', 'label': 'Advertising Frames', 'type': 'integer',
     'default': 4, 'min': 1, 'max': 20, 'step': 1},
    {'name': 'gap_ms', 'label': 'Inter-frame Gap (ms)', 'type': 'integer',
     'default': 25, 'min': 5, 'max': 100, 'step': 5},
    {'name': 'save_artifact', 'label': 'Save IQ Artifact', 'type': 'string',
     'default': 'true', 'options': ['true', 'false']},
]}


async def rid_bluetooth_le_iq_generate(component: SensorNode, parameters: Dict[str, Any], node_uid: str = '') -> None:
    await component.run_plugin_operation(component, PLUGIN_NAME, 'rid_ble_iq_generate.py',
                                         dict(parameters or {}), node_uid)


# Single-radio, conducted BLE 1M B210 TX/RX loopback (no antennas).
# Distinct from generic offline IQ generation; it opens physical UHD hardware.
ACTION_TAGS['rid_bluetooth_le_b210_loopback'] = ['All', 'Drone Remote ID', 'protocol.aviation', 'signal.iq']
ACTION_HARDWARE['rid_bluetooth_le_b210_loopback'] = ['USRP B2x0']
rid_bluetooth_le_b210_loopback_schema = {'params': [
    {'name': 'uas_id', 'label': 'Synthetic Drone ID', 'type': 'string',
     'default': 'SIM-FISSURE-01', 'description': 'Synthetic Basic ID; starts SIM; up to 20 ASCII characters.'},
    {'name': 'ble_channel', 'label': 'BLE Advertising Channel', 'type': 'string',
     'default': '38', 'options': ['37', '38', '39'],
     'description': '37=2402 MHz, 38=2426 MHz, 39=2480 MHz. CONDUCTED/SHIELDED ONLY; no antennas.'},
    {'name': 'frames', 'label': 'Advertising Frames', 'type': 'integer',
     'default': 12, 'min': 2, 'max': 20, 'step': 1},
    {'name': 'gap_ms', 'label': 'Inter-frame Gap (ms)', 'type': 'integer',
     'default': 25, 'min': 5, 'max': 100, 'step': 5},
    {'name': 'device_args', 'label': 'B210 UHD Device Args', 'type': 'string',
     'default': 'type=b200', 'description': 'Node-configured B210 serial is selected automatically unless serial= is specified.'},
    {'name': 'tx_gain', 'label': 'TX Gain (dB)', 'type': 'number',
     'default': 50, 'min': 0, 'max': 60, 'step': 1, 'decimals': 0,
     'description': 'Conducted TX/RX port only; verify external attenuation physically.'},
    {'name': 'rx_gain', 'label': 'RX Gain (dB)', 'type': 'number',
     'default': 55, 'min': 0, 'max': 60, 'step': 1, 'decimals': 0,
     'description': 'B210 RX2 cabled receiver port.'},
]}


async def rid_bluetooth_le_b210_loopback(component: SensorNode, parameters: Dict[str, Any], node_uid: str = '') -> None:
    from pathlib import Path
    import sys
    path = str(Path(__file__).resolve().parent / 'scripts')
    if path not in sys.path:
        sys.path.insert(0, path)
    from rid_node_hardware import configured_b210_parameters
    await component.run_plugin_operation(component, PLUGIN_NAME, 'rid_b210_loopback.py',
                                         configured_b210_parameters(component, parameters), node_uid)



# Independent Bluetooth LE transmit on B210; no second radio required.
ACTION_TAGS['rid_bluetooth_le_b210_transmit'] = ['All', 'Drone Remote ID', 'protocol.aviation', 'signal.iq']
ACTION_HARDWARE['rid_bluetooth_le_b210_transmit'] = ['USRP B2x0']
rid_bluetooth_le_b210_transmit_schema = {'params': [
    {'name': 'uas_id', 'label': 'Synthetic Drone ID', 'type': 'string', 'default': 'SIM-FISSURE-01', 'description': 'Synthetic BLE Basic ID; optionally alternate with Location/Vector. Conducted/shielded lab use.'},
    {'name': 'include_location', 'label': 'Transmit Location/Vector', 'type': 'string',
     'default': 'true', 'options': ['true', 'false'],
     'description': 'Broadcast Basic ID and synthetic Location/Vector frames using the same test MAC; moving trajectories require this enabled.'},
    {'name': 'latitude', 'label': 'Synthetic Latitude (deg)', 'type': 'number',
     'default': 40.722, 'min': -90, 'max': 90, 'decimals': 6, 'step': 0.001},
    {'name': 'longitude', 'label': 'Synthetic Longitude (deg)', 'type': 'number',
     'default': -74.020, 'min': -180, 'max': 180, 'decimals': 6, 'step': 0.001},
    {'name': 'altitude_m', 'label': 'Geodetic Altitude (m)', 'type': 'number',
     'default': 35, 'min': -999, 'max': 10000, 'decimals': 1, 'step': 1},
    {'name': 'speed_mps', 'label': 'Ground Speed (m/s)', 'type': 'number',
     'default': 4, 'min': 0, 'max': 254, 'decimals': 2, 'step': 0.25},
    {'name': 'heading_deg', 'label': 'Heading (deg)', 'type': 'number',
     'default': 90, 'min': 0, 'max': 360, 'decimals': 1, 'step': 1},
    {'name': 'trajectory_mode', 'label': 'Trajectory Mode', 'type': 'string',
     'default': 'static', 'options': ['static', 'straight', 'circle', 'waypoints'],
     'description': 'Static preserves Phase 5M behavior. Moving modes broadcast a new synthetic Location/Vector message every second.'},
    {'name': 'circle_radius_m', 'label': 'Circle Radius (m)', 'type': 'number',
     'default': 60, 'min': 5, 'max': 10000, 'decimals': 0, 'step': 5,
     'description': 'For Circle mode, latitude/longitude specify the center; flight begins north of center and moves clockwise.'},
    {'name': 'waypoints', 'label': 'Waypoints (lat,lon[,alt];...)', 'type': 'string',
     'default': '', 'description': 'For Waypoints mode: starting latitude/longitude/altitude are the first point; enter destinations separated by semicolons. Flight stops at last point.'},
    {'name': 'ble_channel', 'label': 'BLE Advertising Channel', 'type': 'string', 'default': '38', 'options': ['37', '38', '39']},
    {'name': 'duration_s', 'label': 'Transmit Duration (s, 0=Until Stop)', 'type': 'number', 'default': 30, 'min': 0, 'max': 3600, 'decimals': 0, 'step': 1},
    {'name': 'frames', 'label': 'Frames per Repeated Batch', 'type': 'integer', 'default': 12, 'min': 1, 'max': 20, 'step': 1},
    {'name': 'gap_ms', 'label': 'Inter-frame Gap (ms)', 'type': 'integer', 'default': 25, 'min': 5, 'max': 100, 'step': 5},
    {'name': 'device_args', 'label': 'B210 UHD Device Args', 'type': 'string', 'default': 'type=b200', 'description': 'The configured Sensor Node B210 serial is used automatically.'},
    {'name': 'tx_gain', 'label': 'B210 TX Gain (dB)', 'type': 'number', 'default': 50, 'min': 0, 'max': 60, 'decimals': 0, 'step': 1},
]}


async def rid_bluetooth_le_b210_transmit(component: SensorNode, parameters: Dict[str, Any], node_uid: str = '') -> None:
    from pathlib import Path
    import sys
    path = str(Path(__file__).resolve().parent / 'scripts')
    if path not in sys.path:
        sys.path.insert(0, path)
    from rid_node_hardware import configured_b210_parameters
    await component.run_plugin_operation(component, PLUGIN_NAME, 'rid_bluetooth_le_b210_transmit.py',
                                         configured_b210_parameters(component, parameters), node_uid)


# Independent Bluetooth LE receive on B210; no second radio required.
ACTION_TAGS['rid_bluetooth_le_b210_receive'] = ['All', 'Drone Remote ID', 'protocol.aviation', 'tactical.detection']
ACTION_HARDWARE['rid_bluetooth_le_b210_receive'] = ['USRP B2x0']
rid_bluetooth_le_b210_receive_schema = {'params': [
    {'name': 'ble_channel', 'label': 'BLE Advertising Channel', 'type': 'string', 'default': '38', 'options': ['37', '38', '39']},
    {'name': 'duration_s', 'label': 'Receive Duration (s, 0=Continuous)', 'type': 'number', 'default': 0, 'min': 0, 'max': 86400, 'decimals': 0, 'step': 1, 'description': 'Processes live BLE packets in memory; no IQ file is recorded. 0 runs until Stop.'},
    {'name': 'device_args', 'label': 'B210 UHD Device Args', 'type': 'string', 'default': 'type=b200', 'description': 'The configured Sensor Node B210 serial is used automatically.'},
    {'name': 'rx_gain', 'label': 'B210 RX Gain (dB)', 'type': 'number', 'default': 55, 'min': 0, 'max': 76, 'decimals': 0, 'step': 1},
    {'name': 'rx_antenna', 'label': 'B210 RX Antenna', 'type': 'string', 'default': 'TX/RX', 'options': ['TX/RX', 'RX2']},
]}


async def rid_bluetooth_le_b210_receive(component: SensorNode, parameters: Dict[str, Any], node_uid: str = '') -> None:
    from pathlib import Path
    import sys
    path = str(Path(__file__).resolve().parent / 'scripts')
    if path not in sys.path:
        sys.path.insert(0, path)
    from rid_node_hardware import configured_b210_parameters
    await component.run_plugin_operation(component, PLUGIN_NAME, 'rid_bluetooth_le_b210_receive.py',
                                         configured_b210_parameters(component, parameters), node_uid)


# Independent Bluetooth LE transmit on HACKRF; no second radio required.
ACTION_TAGS['rid_bluetooth_le_hackrf_transmit'] = ['All', 'Drone Remote ID', 'protocol.aviation', 'signal.iq']
ACTION_HARDWARE['rid_bluetooth_le_hackrf_transmit'] = ['HackRF']
rid_bluetooth_le_hackrf_transmit_schema = {'params': [
    {'name': 'uas_id', 'label': 'Synthetic Drone ID', 'type': 'string', 'default': 'SIM-FISSURE-01', 'description': 'Synthetic BLE Basic ID; optionally alternate with Location/Vector. Conducted/shielded lab use.'},
    {'name': 'include_location', 'label': 'Transmit Location/Vector', 'type': 'string',
     'default': 'true', 'options': ['true', 'false'],
     'description': 'Broadcast Basic ID and synthetic Location/Vector frames using the same test MAC; moving trajectories require this enabled.'},
    {'name': 'latitude', 'label': 'Synthetic Latitude (deg)', 'type': 'number',
     'default': 40.722, 'min': -90, 'max': 90, 'decimals': 6, 'step': 0.001},
    {'name': 'longitude', 'label': 'Synthetic Longitude (deg)', 'type': 'number',
     'default': -74.020, 'min': -180, 'max': 180, 'decimals': 6, 'step': 0.001},
    {'name': 'altitude_m', 'label': 'Geodetic Altitude (m)', 'type': 'number',
     'default': 35, 'min': -999, 'max': 10000, 'decimals': 1, 'step': 1},
    {'name': 'speed_mps', 'label': 'Ground Speed (m/s)', 'type': 'number',
     'default': 4, 'min': 0, 'max': 254, 'decimals': 2, 'step': 0.25},
    {'name': 'heading_deg', 'label': 'Heading (deg)', 'type': 'number',
     'default': 90, 'min': 0, 'max': 360, 'decimals': 1, 'step': 1},
    {'name': 'trajectory_mode', 'label': 'Trajectory Mode', 'type': 'string',
     'default': 'static', 'options': ['static', 'straight', 'circle', 'waypoints'],
     'description': 'Static preserves Phase 5M behavior. Moving modes broadcast a new synthetic Location/Vector message every second.'},
    {'name': 'circle_radius_m', 'label': 'Circle Radius (m)', 'type': 'number',
     'default': 60, 'min': 5, 'max': 10000, 'decimals': 0, 'step': 5,
     'description': 'For Circle mode, latitude/longitude specify the center; flight begins north of center and moves clockwise.'},
    {'name': 'waypoints', 'label': 'Waypoints (lat,lon[,alt];...)', 'type': 'string',
     'default': '', 'description': 'For Waypoints mode: starting latitude/longitude/altitude are the first point; enter destinations separated by semicolons. Flight stops at last point.'},
    {'name': 'ble_channel', 'label': 'BLE Advertising Channel', 'type': 'string', 'default': '38', 'options': ['37', '38', '39']},
    {'name': 'duration_s', 'label': 'Transmit Duration (s, 0=Until Stop)', 'type': 'number', 'default': 30, 'min': 0, 'max': 3600, 'decimals': 0, 'step': 1},
    {'name': 'tx_interval_ms', 'label': 'Basic ID + Location Cycle (ms)', 'type': 'integer', 'default': 1000, 'min': 500, 'max': 2000, 'step': 500, 'description': 'One Basic ID and (optionally) one Location frame per cycle, default 1 Hz each. Conducted/shielded lab use.'},
    {'name': 'hackrf_args', 'label': 'HackRF Device Args (blank=Auto)', 'type': 'string', 'default': '', 'description': 'Blank uses the first available HackRF.'},
    {'name': 'tx_gain', 'label': 'HackRF TX VGA (dB)', 'type': 'number', 'default': 40, 'min': 0, 'max': 47, 'decimals': 0, 'step': 1, 'description': 'RF amplifier disabled; conducted/shielded test only.'},
    {'name': 'tx_lo_offset_khz', 'label': 'HackRF TX LO Offset (kHz)', 'type': 'integer', 'default': 1000, 'min': 0, 'max': 1000, 'step': 250, 'description': 'Tune HackRF below BLE channel and digitally shift the packet back to the intended frequency. 0=legacy center-tuned TX. Does not power off TX between packets.'},
]}


async def rid_bluetooth_le_hackrf_transmit(component: SensorNode, parameters: Dict[str, Any], node_uid: str = '') -> None:
    await component.run_plugin_operation(component, PLUGIN_NAME, 'rid_bluetooth_le_hackrf_transmit.py',
                                         dict(parameters or {}), node_uid)


# Independent Bluetooth LE receive on HACKRF; no second radio required.
ACTION_TAGS['rid_bluetooth_le_hackrf_receive'] = ['All', 'Drone Remote ID', 'protocol.aviation', 'tactical.detection']
ACTION_HARDWARE['rid_bluetooth_le_hackrf_receive'] = ['HackRF']
rid_bluetooth_le_hackrf_receive_schema = {'params': [
    {'name': 'ble_channel', 'label': 'BLE Advertising Channel', 'type': 'string', 'default': '38', 'options': ['37', '38', '39']},
    {'name': 'duration_s', 'label': 'Receive Duration (s, 0=Continuous)', 'type': 'number', 'default': 0, 'min': 0, 'max': 86400, 'decimals': 0, 'step': 1, 'description': 'Processes live BLE packets in memory; no IQ file is recorded. 0 runs until Stop.'},
    {'name': 'hackrf_args', 'label': 'HackRF Device Args (blank=Auto)', 'type': 'string', 'default': '', 'description': 'Blank uses the first available HackRF.'},
    {'name': 'hackrf_lna_gain', 'label': 'HackRF RX LNA (dB)', 'type': 'number', 'default': 24, 'min': 0, 'max': 40, 'decimals': 0, 'step': 8},
    {'name': 'hackrf_vga_gain', 'label': 'HackRF RX VGA (dB)', 'type': 'number', 'default': 24, 'min': 0, 'max': 62, 'decimals': 0, 'step': 2},
]}


async def rid_bluetooth_le_hackrf_receive(component: SensorNode, parameters: Dict[str, Any], node_uid: str = '') -> None:
    await component.run_plugin_operation(component, PLUGIN_NAME, 'rid_bluetooth_le_hackrf_receive.py',
                                         dict(parameters or {}), node_uid)

