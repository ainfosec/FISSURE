"""Decode recorded 802.11 Wi-Fi Beacon Remote ID PCAP using upstream Core C."""
import asyncio
import json
import logging
import os
from pathlib import Path
import sys

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
FISSURE_ROOT = PLUGIN_ROOT.parent.parent
for path in (str(FISSURE_ROOT), str(PLUGIN_ROOT / "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fissure.utils.plugins.operations import Operation
from rid_observations import boolean
from rid_reporting import ObservationReporter, status
from rid_wifi_pcap import read_pcap
from rid_preflight import check_decoder


def resolve_decoder(configured="", plugin_root=PLUGIN_ROOT, home=None):
    """Find the per-node decoder; do not store compiled binaries in the plugin ZIP.

    Priority: operator override, persistent installation, legacy plugin-local build.
    Return the intended path even if missing, for an actionable error message.
    """
    if configured and str(configured).strip():
        return Path(str(configured).strip()).expanduser()
    home = Path(home) if home is not None else Path.home()
    persistent = home / ".local" / "share" / "fissure" / "drone_remote_id" / "bin" / "rid_odid_decode"
    legacy = Path(plugin_root) / "scripts" / "rid_odid_decode"
    if persistent.is_file():
        return persistent
    if legacy.is_file():
        return legacy
    return persistent


class OperationMain(Operation):
    def __init__(self, pcap_file="", decoder_path="", capture_origin="test",
                 replay_interval_s=0.25, max_packets=5000, emit_targets=True,
                 save_artifact=True, node_uid="", logger=logging.getLogger(__name__),
                 detection_callback=None, target_callback=None, status_callback=None,
                 artifact_manager=None):
        super().__init__(node_uid=node_uid, logger=logger, detection_callback=detection_callback,
                         target_callback=target_callback, status_callback=status_callback,
                         artifact_manager=artifact_manager)
        self.pcap_file = str(pcap_file or "").strip()
        self.decoder_path = str(decoder_path or "").strip()
        self.capture_origin = str(capture_origin or "test").strip().lower()
        self.replay_interval_s = float(replay_interval_s)
        self.max_packets = int(float(max_packets))
        if self.capture_origin not in ("test", "recorded"):
            raise ValueError("Capture Origin must be test or recorded")
        if not 0 <= self.replay_interval_s <= 10 or not 1 <= self.max_packets <= 100000:
            raise ValueError("Invalid replay settings")
        self.reporter = ObservationReporter(self, boolean(emit_targets, True),
                                            boolean(save_artifact, True), "rid_wifi_pcap_replay")

    @staticmethod
    def get_resources():
        return {}

    async def run(self):
        path = Path(self.pcap_file).expanduser()
        if not self.pcap_file or not path.is_file():
            message = "Wi-Fi PCAP not found on Sensor Node: %s" % path
            await status(self, message)
            raise FileNotFoundError(message)
        decoder = resolve_decoder(self.decoder_path)
        try:
            await check_decoder(decoder)
        except Exception as exc:
            self.logger.error('Remote ID Wi-Fi PCAP dependency check failed: %s', exc)
            await status(self, str(exc))
            raise
        if self._stop:
            return
        self.reporter.start()
        completion, error, proc = "complete", "", None
        candidates = 0
        await status(self, "Remote ID Wi-Fi Beacon PCAP replay started (offline)")
        try:
            proc = await asyncio.create_subprocess_exec(str(decoder), stdin=asyncio.subprocess.PIPE,
                                                         stdout=asyncio.subprocess.PIPE,
                                                         stderr=asyncio.subprocess.PIPE)
            for timestamp, transmitter_mac, payload in read_pcap(path, self.max_packets):
                if self._stop:
                    completion = "stopped"
                    break
                candidates += 1
                proc.stdin.write(payload.hex().encode("ascii") + b"\n")
                await proc.stdin.drain()
                line = await asyncio.wait_for(proc.stdout.readline(), timeout=2.0)
                if not line:
                    detail = ""
                    if proc.stderr is not None:
                        # A missing linked libopendroneid.so is reported on stderr.
                        detail = (await proc.stderr.read(1024)).decode("utf-8", "replace").strip()
                    message = "Remote ID C decoder exited without output"
                    if detail:
                        message += ": " + detail[:500]
                    raise RuntimeError(message)
                try:
                    msg = json.loads(line.decode("utf-8"))
                    if msg.get("ok") is not True:
                        self.reporter.invalid += 1
                        continue
                    drone = {"uas_id": msg["uas_id"], "id_type": str(msg.get("id_type", "unknown")),
                             "latitude": msg.get("latitude"), "longitude": msg.get("longitude"),
                             "altitude_m": msg.get("altitude_m"), "speed_mps": msg.get("speed_mps"),
                             "heading_deg": msg.get("heading_deg"), "emergency": msg.get("emergency", False),
                             "operator_latitude": msg.get("operator_latitude"),
                             "operator_longitude": msg.get("operator_longitude")}
                    observation = {"schema": "fissure.rid.decoded_observation.v1",
                                   "simulated": self.capture_origin == "test", "replayed": True,
                                   "timestamp_utc": timestamp, "transport": "wifi_beacon",
                                   "source": "opendroneid_core_c_wifi_pcap", "drone": drone,
                                   "radio": {"transmitter_mac": transmitter_mac}}
                    await self.reporter.ingest(observation)
                except (KeyError, TypeError, ValueError) as exc:
                    self.reporter.invalid += 1
                    self.logger.warning("Remote ID replay rejected decoder output: %s", exc)
                await asyncio.sleep(0)
                if self._stop:
                    completion = "stopped"
                    break
                if self.replay_interval_s and not await self._sleep_stop_aware(self.replay_interval_s):
                    completion = "stopped"
                    break
            if not candidates and completion == "complete":
                raise ValueError("No matching Wi-Fi Beacon Remote ID packs found; check PCAP link type")
            if not self.reporter.total and completion == "complete":
                raise ValueError("No decodable Remote ID Basic ID messages in %d candidate packs" % candidates)
        except asyncio.CancelledError:
            completion = "cancelled"
            raise
        except Exception as exc:
            completion, error = "error", "%s: %s" % (type(exc).__name__, exc)
            raise
        finally:
            if proc is not None:
                try:
                    if proc.stdin and not proc.stdin.is_closing():
                        proc.stdin.close()
                    if proc.returncode is None:
                        proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except (ProcessLookupError, asyncio.TimeoutError):
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
            try:
                # An already-running Sensor Node may have cached the older
                # rid_reporting module after a plugin ZIP replacement.
                flush = getattr(self.reporter, "flush_targets", None)
                if callable(flush):
                    await flush()
                else:
                    self.logger.warning("Remote ID reporter does not support final Target flush; restart FISSURE to refresh plugin modules")
            except asyncio.CancelledError:
                raise
            except Exception:
                self.logger.exception("Remote ID final Target publish failed")
            artifact_id = self.reporter.finish(completion, error)
            await status(self, "Remote ID Wi-Fi PCAP %s: %d accepted, %d rejected, Artifact %s" % (
                completion, self.reporter.total, self.reporter.invalid, artifact_id or "disabled"))


if __name__ == "__main__":
    from fissure.utils.plugins.test_operation import run_test
    run_test(OperationMain, {}, {})
