"""Strict Phase 1 *synthetic observation* normalization and generation.

No ASTM F3411 decoding or RF claim is made. The normalized input schema is
our explicit test schema, not dump3411's native JSON format.
"""
from datetime import datetime, timezone
import math
from typing import Any, Dict, Iterator

SCHEMA = "fissure.rid.simulated_observation.v1"
DECODED_SCHEMA = "fissure.rid.decoded_observation.v1"
TRANSPORTS = {"ble_legacy", "ble_extended", "ble5", "wifi_beacon", "wifi_nan", "unknown"}


def boolean(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def maybe_float(value: Any, lower=None, upper=None):
    if value is None or value == "":
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(result):
        return None
    if lower is not None and result < lower:
        return None
    if upper is not None and result > upper:
        return None
    return result


def as_utc(value: str):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Synthetic observation requires timestamp_utc")
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if when.tzinfo is None:
            raise ValueError("timestamp_utc must include timezone")
        when = when.astimezone(timezone.utc)
        return when.isoformat().replace("+00:00", "Z"), when.timestamp()
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Invalid timestamp_utc") from exc


def normalize(raw: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("schema") not in (SCHEMA, DECODED_SCHEMA):
        raise ValueError("Expected FISSURE synthetic or decoded observation schema")
    if raw.get("schema") == SCHEMA and raw.get("simulated") is not True:
        raise ValueError("Synthetic observation must have simulated:true")
    if raw.get("schema") == DECODED_SCHEMA:
        if not isinstance(raw.get("simulated"), bool) or not isinstance(raw.get("replayed"), bool):
            raise ValueError("Decoded Remote ID observations require explicit simulated/replayed booleans")
        if raw["replayed"] is False and (raw["simulated"] is not False or raw.get("capture_origin") != "live"):
            raise ValueError("Live Remote ID observations require explicit live capture origin")
    drone = raw.get("drone")
    if not isinstance(drone, dict):
        raise ValueError("Observation missing drone")
    uas_id = drone.get("uas_id")
    if not isinstance(uas_id, str) or not (1 <= len(uas_id.strip()) <= 120):
        raise ValueError("Observation missing valid uas_id")
    uas_id = uas_id.strip()
    timestamp, epoch = as_utc(raw.get("timestamp_utc"))
    transport = str(raw.get("transport") or "unknown").lower()
    if transport not in TRANSPORTS:
        transport = "unknown"
    latitude = maybe_float(drone.get("latitude"), -90, 90)
    longitude = maybe_float(drone.get("longitude"), -180, 180)
    valid_position = latitude is not None and longitude is not None
    if not valid_position:
        latitude = longitude = None
    radio = raw.get("radio") or {}
    if not isinstance(radio, dict):
        radio = {}
    altitude = maybe_float(drone.get("altitude_m"), -10000, 100000)
    speed = maybe_float(drone.get("speed_mps"), 0, 1000)
    heading = maybe_float(drone.get("heading_deg"), 0, 360)
    return {
        "schema": raw["schema"],
        "simulated": raw["simulated"],
        "replayed": bool(raw.get("replayed", False)),
        "capture_origin": "live" if raw.get("capture_origin") == "live" else ("test" if raw["simulated"] else "recorded"),
        "timestamp_utc": timestamp,
        "epoch": epoch,
        "uas_id": uas_id,
        "id_type": str(drone.get("id_type") or "unknown")[:80],
        "latitude": latitude,
        "longitude": longitude,
        "position_valid": valid_position,
        "altitude_m": altitude,
        "speed_mps": speed,
        "heading_deg": heading,
        "emergency": bool(drone.get("emergency", False)),
        "transport": transport,
        "rssi_dbm": maybe_float(radio.get("rssi_dbm"), -200, 100),
        "source": str(raw.get("source") or "synthetic")[:80],
        "sequence": raw.get("sequence"),
        "position_semantics": ("synthetic_self_reported_not_rf_geolocation" if raw["simulated"]
                                else "live_self_reported_not_rf_geolocation" if raw.get("capture_origin") == "live"
                                else "recorded_self_reported_not_rf_geolocation"),
        "operator_latitude": maybe_float(drone.get("operator_latitude"), -90, 90),
        "operator_longitude": maybe_float(drone.get("operator_longitude"), -180, 180),
        "transmitter_mac": str(radio.get("transmitter_mac") or "")[:32],
    }


def generate(drone_count: int, steps: int, latitude: float, longitude: float) -> Iterator[Dict[str, Any]]:
    """Generate valid synthetic messages; no over-the-air signal or packets."""
    for step in range(steps):
        # timestamps are set by the consumer when each update is generated
        for index in range(drone_count):
            lat = latitude + index * 0.004 + step * 0.00003
            lon = longitude + index * 0.004 + step * 0.00005
            if lat > 90 or lon > 180:
                raise ValueError("Simulated route crosses valid coordinate range")
            yield {
                "schema": SCHEMA, "simulated": True,
                "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "source": "fissure_plugin_simulator", "transport": "wifi_beacon" if index % 2 == 0 else "ble_legacy",
                "drone": {
                    "uas_id": "SIM-FISSURE-%03d" % (index + 1), "id_type": "test_identifier",
                    "latitude": round(lat, 7), "longitude": round(lon, 7),
                    "altitude_m": 35.0 + index * 10, "speed_mps": 4.0 + index,
                    "heading_deg": (30 + index * 90) % 360, "emergency": False,
                },
                "radio": {"rssi_dbm": None}, "sequence": step,
            }
