"""Hardware-specific FISSURE Bluetooth LE receive via HACKRF, independent of other radios."""
from pathlib import Path
import logging
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import importlib.util

# Load the installed Operation revision even after a hot plugin update.
_impl = HERE / 'rid_ble_single_sdr.py'
_spec = importlib.util.spec_from_file_location('fissure_rid_ble_single_sdr_phase5d', str(_impl))
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
IndependentBLEOperation = _module.IndependentBLEOperation


class OperationMain(IndependentBLEOperation):
    def __init__(self, uas_id='SIM-FISSURE-01', ble_channel=38, frames=12,
                 gap_ms=25, duration_s=0, device_args='type=b200', hackrf_args='',
                 tx_gain=50, rx_gain=55, hackrf_lna_gain=24, hackrf_vga_gain=24,
                 rx_antenna='TX/RX', node_uid='', logger=logging.getLogger(__name__),
                 detection_callback=None, target_callback=None, status_callback=None,
                 artifact_manager=None):
        super().__init__(radio='hackrf', mode='rx', uas_id=uas_id,
                         ble_channel=ble_channel, frames=frames, gap_ms=gap_ms,
                         duration_s=duration_s, device_args=device_args,
                         hackrf_args=hackrf_args, tx_gain=tx_gain, rx_gain=rx_gain,
                         hackrf_lna_gain=hackrf_lna_gain,
                         hackrf_vga_gain=hackrf_vga_gain, rx_antenna=rx_antenna,
                         node_uid=node_uid, logger=logger,
                         detection_callback=detection_callback,
                         target_callback=target_callback,
                         status_callback=status_callback,
                         artifact_manager=artifact_manager)
