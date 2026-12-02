"""Generate offline synthetic BLE 1M Remote ID advertising IQ, no radio access."""
import asyncio
import json
import logging
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
FISSURE_ROOT = ROOT.parent.parent
for entry in (str(FISSURE_ROOT), str(ROOT / 'scripts')):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from fissure.utils.plugins.operations import Operation
from rid_ble_iq import generate
from rid_observations import boolean
from rid_reporting import status


class OperationMain(Operation):
    def __init__(self, uas_id='SIM-FISSURE-01', ble_channel=38, frames=4,
                 gap_ms=25, save_artifact=True, node_uid='', logger=logging.getLogger(__name__),
                 detection_callback=None, target_callback=None, status_callback=None,
                 artifact_manager=None):
        super().__init__(node_uid=node_uid, logger=logger,
                         detection_callback=detection_callback, target_callback=target_callback,
                         status_callback=status_callback, artifact_manager=artifact_manager)
        self.uas_id = str(uas_id)
        self.ble_channel = int(ble_channel)
        self.frames = int(frames)
        self.gap_ms = int(gap_ms)
        self.save_artifact = boolean(save_artifact, True)

    @staticmethod
    def get_resources():
        return {}

    async def run(self):
        if not self.artifact_manager:
            raise RuntimeError('IQ waveform Action needs FISSURE ArtifactManager')
        if self._stop:
            await status(self, 'Remote ID BLE IQ generation stopped before startup')
            return
        await status(self, 'Generating offline synthetic BLE Remote ID IQ (NO RF transmission)')
        _, directory = self.artifact_manager.create_operation_dir(self.opid)
        directory = Path(directory)
        iq_file = directory / 'rid_ble_test_iq.cf32'
        manifest_file = directory / 'rid_ble_test_iq_manifest.json'
        try:
            # Bounded computation with no external process or privileged commands.
            manifest, sigmf = await asyncio.get_running_loop().run_in_executor(
                None, generate, iq_file, manifest_file, self.uas_id,
                self.ble_channel, self.frames, self.gap_ms)
            if self._stop:
                await status(self, 'BLE IQ stimulus generated; Stop requested before Artifact registration')
                return
            if self.save_artifact:
                artifact_id = self.create_artifact(
                    files=[str(iq_file), str(manifest_file), str(sigmf)],
                    name='SYNTHETIC BLE Remote ID IQ Stimulus',
                    artifact_type='remote_id_ble_iq_stimulus',
                    metadata={'schema': manifest['schema'], 'synthetic': True,
                              'rf_transmitted': False, 'rf_received': False,
                              'uas_id': self.uas_id,
                              'ble_channel': self.ble_channel,
                              'center_frequency_hz': manifest['center_frequency_hz'],
                              'sample_rate_hz': manifest['sample_rate_hz'],
                              'frame_count': self.frames, 'sha256': manifest['sha256']})
            else:
                artifact_id = 'disabled'
            await status(self, 'BLE IQ generated: %d bytes at %d Hz; Artifact %s (NO RF)' % (
                manifest['iq_bytes'], manifest['sample_rate_hz'], artifact_id))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.logger.exception('BLE IQ generation failed: %s', exc)
            await status(self, 'BLE IQ generation failed: %s' % exc)
            raise


if __name__ == '__main__':
    from fissure.utils.plugins.test_operation import run_test
    run_test(OperationMain, {}, {})
