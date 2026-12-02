"""Shared rate-limited FISSURE reporting for synthetic and recorded Remote ID observations."""
import asyncio
import csv
import inspect
import time
import json
from pathlib import Path
import uuid

from rid_observations import normalize


async def _callback(callback, *args, **kwargs):
    if callback is None:
        return
    value = callback(*args, **kwargs)
    if inspect.isawaitable(value):
        await asyncio.wait_for(value, timeout=3.0)


async def status(operation, message):
    callback = getattr(operation, "status_callback", None)
    if callback is None:
        return
    try:
        # Canonical Sensor Node callback: (node_uid, opid, message)
        await _callback(callback, operation.node_uid, operation.opid, str(message))
    except asyncio.CancelledError:
        raise
    except Exception:
        operation.logger.exception("Drone Remote ID status callback failed")


class ObservationReporter:
    def __init__(self, operation, emit_targets=True, save_artifact=True, mode="replay"):
        self.operation = operation
        self.emit_targets = bool(emit_targets)
        self.save_artifact = bool(save_artifact)
        self.mode = mode
        self.total = 0
        self.unique = 0
        self.duplicates = 0
        self.invalid = 0
        self.detections_published = 0
        self.target_updates_published = 0
        # Live Tactical state is rate-limited, but every observation is retained in Artifacts.
        self.target_interval_s = 1.0
        self.tracks = {}
        self.sources = set()
        self.test_records = 0
        self.recorded_records = 0
        self.live_records = 0
        self._files = {}
        self._stream = None
        self.artifact_id = ""

    def start(self):
        if not self.save_artifact:
            return
        if not self.operation.artifact_manager:
            raise RuntimeError("Requested Artifact requires FISSURE ArtifactManager")
        _, folder = self.operation.artifact_manager.create_operation_dir(self.operation.opid)
        root = Path(folder)
        self._files = {
            "summary": root / "rid_summary.txt",
            "jsonl": root / "rid_observations.jsonl",
            "csv": root / "rid_tracks.csv",
            "metadata": root / "rid_metadata.json",
        }
        self._stream = self._files["jsonl"].open("w", encoding="utf-8")

    async def ingest(self, raw):
        row = normalize(raw)
        self.total += 1
        self.sources.add(row["source"])
        if row["simulated"]:
            self.test_records += 1
        elif row["capture_origin"] == "live":
            self.live_records += 1
        else:
            self.recorded_records += 1
        if self._stream is not None:
            self._stream.write(json.dumps(row, sort_keys=True) + "\n")
        uas_id = row["uas_id"]
        state = self.tracks.get(uas_id)
        is_new_drone = state is None
        if is_new_drone:
            self.unique += 1
            state = {"id": uas_id, "count": 0, "first_seen": row["timestamp_utc"],
                     "last_seen": row["timestamp_utc"], "latitude": None, "longitude": None,
                     "altitude_m": None, "transports": set(), "last_fingerprint": None,
                     "last_epoch": float("-inf"), "published": False,
                     "last_row": None, "last_published_row": None,
                     "last_publish_mono": float("-inf")}
            self.tracks[uas_id] = state
        state["count"] += 1
        state["transports"].add(row["transport"])
        # A message repeated by another transport is one logical observation,
        # but its raw occurrence remains in the JSONL evidence.
        fingerprint = (row["timestamp_utc"], row["position_valid"], row["latitude"],
                       row["longitude"], row["altitude_m"], row["speed_mps"],
                       row["heading_deg"], row["emergency"])
        if fingerprint == state["last_fingerprint"]:
            self.duplicates += 1
            return
        state["last_fingerprint"] = fingerprint
        if row["epoch"] >= state["last_epoch"]:
            state["last_seen"] = row["timestamp_utc"]
            state["last_epoch"] = row["epoch"]
            state["last_row"] = row
            if row["position_valid"]:
                state["latitude"] = row["latitude"]
                state["longitude"] = row["longitude"]
                state["altitude_m"] = row["altitude_m"]

        # A Detection marks discovery; routine position telemetry updates the Target.
        # Keeping one Detection per message creates an enormous CoT/UI backlog.
        if is_new_drone and not self.operation._stop:
            await self._publish_detection(row)
        if self.operation._stop or state["last_row"] is not row:
            return
        now = time.monotonic()
        if is_new_drone or now - state["last_publish_mono"] >= self.target_interval_s:
            await self._publish_target(row, state)

    async def flush_targets(self):
        """Publish the latest position once on a normal exit or Stop, not every replay sample."""
        if not self.emit_targets or self.operation.target_callback is None:
            return
        for state in self.tracks.values():
            row = state["last_row"]
            if row is not None and row is not state["last_published_row"]:
                await self._publish_target(row, state)

    async def _publish_detection(self, row):
        operation = self.operation
        detection = {
            "kind": "detection", "event_type": "detection", "detector": ("rid_synthetic_observation" if row["simulated"] else
                         "rid_live_protocol" if row["capture_origin"] == "live" else "rid_recorded_protocol"),
            "detection_kind": ("remote_id_simulated_message" if row["simulated"] else
                               "remote_id_live_message" if row["capture_origin"] == "live" else "remote_id_recorded_message"),
            "event_uid": "rid-%s-%s" % (operation.opid, self.total),
            "timestamp": row["epoch"], "observation_time": row["timestamp_utc"],
            "node_uid": operation.node_uid, "source_id": operation.node_uid or "sensor_node",
            "opid": operation.opid, "operation_id": operation.opid,
            "protocol": "Remote ID", "uas_id": row["uas_id"],
            "id_type": row["id_type"], "transport": row["transport"],
            "label": ("SIM " if row["simulated"] else "RID ") + row["uas_id"],
            "description": ("SIMULATED Remote ID observation" if row["simulated"] else
                            "LIVE Remote ID broadcast; self-reported location" if row["capture_origin"] == "live" else
                            "RECORDED Remote ID broadcast; self-reported location"),
            "simulated": row["simulated"], "replayed": row["replayed"],
            "observation_source": row["source"],
            "location_valid": row["position_valid"],
            "location_semantics": row["position_semantics"],
        }
        if row["position_valid"]:
            detection["latitude"] = row["latitude"]
            detection["longitude"] = row["longitude"]
        # Unknown frequencies and altitudes must never be invented.
        for key in ("altitude_m", "speed_mps", "heading_deg", "rssi_dbm"):
            if row[key] is not None:
                detection[key] = row[key]
        try:
            await _callback(operation.detection_callback, detection)
            if operation.detection_callback is not None:
                self.detections_published += 1
        except asyncio.CancelledError:
            raise
        except Exception:
            operation.logger.exception("Remote ID Detection callback failed")

    async def _publish_target(self, row, state):
        operation = self.operation
        if not self.emit_targets or operation.target_callback is None:
            return
        # Do not rewind a moving target when old telemetry arrives out of order.
        if row["epoch"] < state["last_epoch"]:
            return
        target_id = "tgt-" + str(uuid.uuid5(uuid.NAMESPACE_URL, "fissure/rid/%s/drone/%s" % (
            "simulated" if row["simulated"] else "recorded", row["uas_id"])))
        patch = {
            "target_id": target_id, "node_uid": operation.node_uid, "state": "active",
            "simulated": row["simulated"], "replayed": row["replayed"],
            "classification": {"display_label": ("SIM " if row["simulated"] else "RID ") + row["uas_id"],
                               "selected_source": "rid_synthetic" if row["simulated"] else "rid_live" if row["capture_origin"] == "live" else "rid_recorded"},
            "identity": {"protocol": "Remote ID", "device_id": row["uas_id"],
                         "subtype": "Simulated UAS" if row["simulated"] else "Remote ID UAS", "id_type": row["id_type"]},
            "observation_summary": {"count": state["count"], "first_seen": state["first_seen"],
                                    "last_seen": state["last_seen"]},
            "description": "Remote ID %s; reported location is not RF geolocation" % (
                "TEST DATA" if row["simulated"] else "live observation" if row["capture_origin"] == "live" else "recorded replay"),
        }
        if row["position_valid"]:
            location = {"lat": row["latitude"], "lon": row["longitude"],
                        "timestamp": row["timestamp_utc"], "source": "rid_simulated_reported" if row["simulated"] else "rid_live_reported" if row["capture_origin"] == "live" else "rid_recorded_reported"}
            if row["altitude_m"] is not None:
                location["alt"] = row["altitude_m"]
            patch["location"] = location
        history = {"event": "rid_target_updated" if state["published"] else "rid_target_discovered",
                   "plugin": "Drone Remote ID", "action": self.mode,
                   "operation_id": operation.opid, "node_uid": operation.node_uid,
                   "timestamp": row["timestamp_utc"], "uas_id": row["uas_id"],
                   "simulated": row["simulated"], "transport": row["transport"]}
        try:
            await _callback(operation.target_callback, target_id=target_id, patch=patch, history_entry=history)
        except asyncio.CancelledError:
            raise
        except Exception:
            operation.logger.exception("Remote ID Target callback failed")
        else:
            state["published"] = True
            state["last_published_row"] = row
            state["last_publish_mono"] = time.monotonic()
            self.target_updates_published += 1

    def finish(self, completion, error="", diagnostics=None):
        if self._stream is not None:
            self._stream.flush()
            self._stream.close()
            self._stream = None
        if not self._files:
            return ""
        summary = ["FISSURE Drone Remote ID — Observations", "",
                   "Source mode: %s" % self.mode,
                   "Live RF reception on Sensor Node" if self.live_records else
                   "Live Wi-Fi capture; no decoded Remote ID observations" if self.mode == 'rid_wifi_beacon_receive' else
                   "Recorded capture replay, not live RF reception" if self.recorded_records else
                   "SIMULATED DATA ONLY — no live RF capture" if self.test_records else
                   "No Remote ID observations",
                   "Completion: %s" % completion,
                   "Total observations: %d" % self.total,
                   "Unique drone identifiers: %d" % self.unique,
                   "Duplicate cross-transport observations: %d" % self.duplicates,
                   "Rejected input records: %d" % self.invalid,
                   "Detections published (new drones): %d" % self.detections_published,
                   "Target updates published (rate-limited): %d" % self.target_updates_published, "",
                   "Test observations: %d; recorded observations: %d; live observations: %d" % (
                       self.test_records, self.recorded_records, self.live_records),
                   "All coordinates are self-reported, not RF geolocations.", ""]
        if diagnostics:
            summary.append('')
            summary.append('Capture diagnostics:')
            for key, value in sorted(diagnostics.items()):
                summary.append('  %s: %s' % (key, value))
        if error:
            summary.append("Error: %s" % error)
        fieldnames = ["uas_id", "count", "first_seen", "last_seen", "latitude", "longitude",
                      "altitude_m", "transports"]
        with self._files["csv"].open("w", encoding="utf-8", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=fieldnames)
            writer.writeheader()
            for uas_id, state in sorted(self.tracks.items()):
                row = {key: state.get(key) for key in fieldnames}
                row["uas_id"] = uas_id
                row["transports"] = ",".join(sorted(state["transports"]))
                writer.writerow(row)
                summary.append("%s: %d messages; last position: %s, %s" % (
                    uas_id, state["count"], state["latitude"], state["longitude"]))
        self._files["summary"].write_text("\n".join(summary) + "\n", encoding="utf-8")
        metadata = {"schema": "fissure.rid.observations.v1", "simulated": bool(self.test_records) and not bool(self.recorded_records or self.live_records),
                    "replayed": bool(self.recorded_records) and not bool(self.live_records), "rf_transmitted": False,
                    "recorded_records": self.recorded_records, "live_records": self.live_records,
                    "test_records": self.test_records,
                    "sources": sorted(self.sources),
                    "node_uid": self.operation.node_uid, "operation_id": self.operation.opid,
                    "mode": self.mode, "total": self.total, "unique": self.unique,
                    "duplicates": self.duplicates, "invalid": self.invalid,
                    "detections_published": self.detections_published,
                    "target_updates_published": self.target_updates_published,
                    "completion_reason": completion, "error": error}
        if diagnostics:
            metadata["capture_diagnostics"] = dict(diagnostics)
        self._files["metadata"].write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        artifact_id = self.operation.create_artifact(
            files=[str(self._files[key]) for key in ("summary", "csv", "jsonl", "metadata")],
            name="Remote ID observations (%s)" % self.mode,
            artifact_type="remote_id_observations", metadata=metadata)
        if not artifact_id:
            raise RuntimeError("Remote ID Artifact registration failed")
        self.artifact_id = str(artifact_id)
        return self.artifact_id
