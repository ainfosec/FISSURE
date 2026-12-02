"""Hardware-specific FISSURE Bluetooth LE transmit via HACKRF, independent of other radios."""
from pathlib import Path
import logging
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from rid_ble_single_sdr import IndependentBLEOperation


class OperationMain(IndependentBLEOperation):
    def __init__(self, uas_id='SIM-FISSURE-01', ble_channel=38, frames=12,
                 gap_ms=25, duration_s=30, device_args='type=b200', hackrf_args='',
                 tx_gain=40, rx_gain=55, hackrf_lna_gain=24, hackrf_vga_gain=24,
                 rx_antenna='TX/RX', tx_interval_ms=1000, tx_lo_offset_khz=1000,
                 include_location=False, latitude=40.722, longitude=-74.020,
                 altitude_m=35.0, speed_mps=4.0, heading_deg=90.0,
                 trajectory_mode='static', circle_radius_m=60.0, waypoints='',
                 node_uid='', logger=logging.getLogger(__name__),
                 detection_callback=None, target_callback=None, status_callback=None,
                 artifact_manager=None):
        super().__init__(radio='hackrf', mode='tx', uas_id=uas_id,
                         ble_channel=ble_channel, frames=frames, gap_ms=gap_ms,
                         duration_s=duration_s, device_args=device_args,
                         hackrf_args=hackrf_args, tx_gain=tx_gain, rx_gain=rx_gain,
                         hackrf_lna_gain=hackrf_lna_gain,
                         hackrf_vga_gain=hackrf_vga_gain, rx_antenna=rx_antenna,
                         tx_interval_ms=tx_interval_ms, tx_lo_offset_khz=tx_lo_offset_khz,
                         include_location=include_location, latitude=latitude,
                         longitude=longitude, altitude_m=altitude_m,
                         speed_mps=speed_mps, heading_deg=heading_deg,
                         trajectory_mode=trajectory_mode,
                         circle_radius_m=circle_radius_m, waypoints=waypoints,
                         node_uid=node_uid, logger=logger,
                         detection_callback=detection_callback,
                         target_callback=target_callback,
                         status_callback=status_callback,
                         artifact_manager=artifact_manager)
