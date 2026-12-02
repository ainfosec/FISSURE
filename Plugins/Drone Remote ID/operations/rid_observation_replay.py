"""Replay explicit synthetic Remote ID JSONL, no radio or PCAP demodulation."""
import asyncio
import json
import logging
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


class OperationMain(Operation):
    def __init__(self, source_file="", replay_interval_s=0.25, max_observations=5000,
                 emit_targets=True, save_artifact=True, node_uid="",
                 logger=logging.getLogger(__name__), detection_callback=None,
                 target_callback=None, status_callback=None, artifact_manager=None):
        super().__init__(node_uid=node_uid, logger=logger, detection_callback=detection_callback,
                         target_callback=target_callback, status_callback=status_callback,
                         artifact_manager=artifact_manager)
        self.source_file = str(source_file or "").strip()
        self.replay_interval_s = float(replay_interval_s)
        self.max_observations = int(float(max_observations))
        if not 0 <= self.replay_interval_s <= 30 or not 1 <= self.max_observations <= 100000:
            raise ValueError("Invalid replay interval or maximum records")
        self.reporter = ObservationReporter(self, boolean(emit_targets, True),
                                            boolean(save_artifact, True), "rid_observation_replay")

    @staticmethod
    def get_resources():
        return {}

    async def run(self):
        path = Path(self.source_file).expanduser()
        if not self.source_file or not path.is_file():
            raise FileNotFoundError("Remote ID synthetic JSONL file not found on Sensor Node: %s" % path)
        self.reporter.start()
        completion, error = "complete", ""
        await status(self, "Remote ID synthetic observation replay started (no RF)")
        try:
            with path.open("r", encoding="utf-8", errors="replace") as input_stream:
                for line_no, line in enumerate(input_stream, 1):
                    if self._stop:
                        completion = "stopped"
                        break
                    if not line.strip():
                        continue
                    if self.reporter.total >= self.max_observations:
                        break
                    try:
                        parsed = json.loads(line)
                        await self.reporter.ingest(parsed)
                    except (ValueError, TypeError, KeyError) as exc:
                        self.reporter.invalid += 1
                        self.logger.warning("Remote ID replay rejected input line %d: %s", line_no, exc)
                    # Always yield for Stop, even during a zero-gap bulk replay.
                    await asyncio.sleep(0)
                    if self._stop:
                        completion = "stopped"
                        break
                    if self.replay_interval_s:
                        if not await self._sleep_stop_aware(self.replay_interval_s):
                            completion = "stopped"
                            break
            if self.reporter.total == 0:
                raise ValueError("No valid synthetic Remote ID observations in file")
        except asyncio.CancelledError:
            completion = "cancelled"
            raise
        except Exception as exc:
            completion, error = "error", "%s: %s" % (type(exc).__name__, exc)
            raise
        finally:
            # Preserve the final position without flooding Tactical during replay.
            # Flush before Artifact creation so reporting totals are accurate.
            try:
                await self.reporter.flush_targets()
            except asyncio.CancelledError:
                raise
            except Exception:
                self.logger.exception("Remote ID final Target update failed")
            artifact_id = self.reporter.finish(completion, error)
            await status(self, "Remote ID replay %s: %d valid, %d rejected, Artifact %s" % (
                completion, self.reporter.total, self.reporter.invalid, artifact_id or "disabled"))


if __name__ == "__main__":
    from fissure.utils.plugins.test_operation import run_test
    run_test(OperationMain, {}, {})
