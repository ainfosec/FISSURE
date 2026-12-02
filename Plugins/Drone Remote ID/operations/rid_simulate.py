"""Simulated, file-free Remote ID Action. Never generates RF waveforms."""
import asyncio
import logging
from pathlib import Path
import sys

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
FISSURE_ROOT = PLUGIN_ROOT.parent.parent
for path in (str(FISSURE_ROOT), str(PLUGIN_ROOT / "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

from fissure.utils.plugins.operations import Operation
from rid_observations import boolean, generate
from rid_reporting import ObservationReporter, status


class OperationMain(Operation):
    def __init__(self, drone_count=2, position_updates=20, interval_s=0.5,
                 base_latitude=40.722, base_longitude=-74.020,
                 emit_targets=True, save_artifact=True, node_uid="",
                 logger=logging.getLogger(__name__), detection_callback=None,
                 target_callback=None, status_callback=None, artifact_manager=None):
        super().__init__(node_uid=node_uid, logger=logger, detection_callback=detection_callback,
                         target_callback=target_callback, status_callback=status_callback,
                         artifact_manager=artifact_manager)
        self.drone_count = int(float(drone_count))
        self.position_updates = int(float(position_updates))
        self.interval_s = float(interval_s)
        self.base_latitude = float(base_latitude)
        self.base_longitude = float(base_longitude)
        if not 1 <= self.drone_count <= 10 or not 1 <= self.position_updates <= 500:
            raise ValueError("Simulated drone or update count out of range")
        if not 0.1 <= self.interval_s <= 30:
            raise ValueError("Simulation interval out of range")
        if not -89 <= self.base_latitude <= 89 or not -179 <= self.base_longitude <= 179:
            raise ValueError("Simulated start location out of range")
        self.reporter = ObservationReporter(self, boolean(emit_targets, True),
                                            boolean(save_artifact, True), "rid_simulate")

    @staticmethod
    def get_resources():
        return {}

    async def run(self):
        self.reporter.start()
        completion, error = "complete", ""
        await status(self, "Remote ID synthetic drone simulation started (no RF)")
        try:
            for index, raw in enumerate(generate(self.drone_count, self.position_updates,
                                                 self.base_latitude, self.base_longitude)):
                if self._stop:
                    completion = "stopped"
                    break
                await self.reporter.ingest(raw)
                # After each full drone update round, yield and honor Stop.
                if (index + 1) % self.drone_count == 0:
                    await asyncio.sleep(0)
                    if index + 1 < self.drone_count * self.position_updates:
                        if not await self._sleep_stop_aware(self.interval_s):
                            completion = "stopped"
                            break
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
            await status(self, "Remote ID simulation %s: %d synthetic observations, Artifact %s" % (
                completion, self.reporter.total, artifact_id or "disabled"))


if __name__ == "__main__":
    from fissure.utils.plugins.test_operation import run_test
    run_test(OperationMain, {}, {})
