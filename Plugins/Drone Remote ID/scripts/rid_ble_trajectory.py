"""Bounded, sample-paced synthetic OpenDroneID BLE flight trajectories.

Only for authorized conducted/shielded laboratory RF.  Every motion frame
contains *self-reported synthetic position*, not RF geolocation.  The
continuous streaming waveform uses small per-message buffers; it never
allocates, stores, or replays an entire route as multi-gigabyte IQ.
"""
import numpy as np

from rid_flight_path import (FlightPath, validate_flight_plan, _numbers, _destination,
                             _distance_and_heading, R_EARTH_M, MODES, UPDATE_INTERVAL_MS)

from rid_ble_iq import (SAMPLE_RATE_HZ, FREQUENCIES_HZ, basic_id_message,
                        gfsk_iq, legacy_advertisement, location_message)

LOCATION_OFFSET_MS = 25


def validate_plan(mode='static', latitude=40.722, longitude=-74.02,
                  altitude_m=35, speed_mps=4, heading_deg=90,
                  circle_radius_m=60, waypoints='', uas_id='SIM-FISSURE-01',
                  ble_channel=37):
    """Validate flight plan and BLE-specific parameters before opening radio."""
    plan = validate_flight_plan(mode, latitude, longitude, altitude_m, speed_mps,
                                heading_deg, circle_radius_m, waypoints)
    if int(ble_channel) not in FREQUENCIES_HZ:
        raise ValueError('BLE advertising channel must be 37, 38, or 39')
    basic_id_message(uas_id)
    location_message(plan['latitude'], plan['longitude'], plan['altitude_m'],
                     plan['speed_mps'], plan['heading_deg'])
    plan['schema'] = 'fissure.rid.ble_trajectory.v1'
    plan['uas_id'] = str(uas_id)
    plan['ble_channel'] = int(ble_channel)
    return plan


class TrajectoryIQSource:
    """Pure-Python sample-paced IQ generation, safe for GNU Radio work().

    Only the current Basic ID and Location packet (~3K samples total) are
    buffered. Output arrays can cross arbitrary packet/cycle boundaries.
    """
    def __init__(self, plan):
        self.plan = dict(plan)
        self.flight = FlightPath(plan)
        self.cycle_samples = SAMPLE_RATE_HZ * UPDATE_INTERVAL_MS // 1000
        self.location_offset_samples = SAMPLE_RATE_HZ * LOCATION_OFFSET_MS // 1000
        self.cursor = 0
        self._cycle = -1
        basic = legacy_advertisement(plan['uas_id'], plan['ble_channel'])
        self._basic = gfsk_iq(basic).astype(np.complex64, copy=False)
        self._location = None
        self._position = None
        if self.location_offset_samples + len(self._basic) > self.cycle_samples:
            raise ValueError('Trajectory packets exceed cycle duration')

    def _prepare(self, cycle):
        if cycle == self._cycle:
            return
        self._cycle = cycle
        self._position = self.flight.at(cycle * UPDATE_INTERVAL_MS / 1000.0)
        pos = self._position
        message = location_message(pos['latitude'], pos['longitude'], pos['altitude_m'],
                                   pos['speed_mps'], pos['heading_deg'],
                                   vertical_speed_mps=pos['vertical_speed_mps'])
        self._location = gfsk_iq(legacy_advertisement(
            self.plan['uas_id'], self.plan['ble_channel'], message=message)).astype(np.complex64, copy=False)

    @staticmethod
    def _copy_packet(out, offset, packet_start, packet):
        start = max(offset, packet_start)
        end = min(offset + len(out), packet_start + len(packet))
        if end > start:
            out[start - offset:end - offset] = packet[start - packet_start:end - packet_start]

    def fill(self, out):
        n = len(out)
        written = 0
        while written < n:
            cycle, offset = divmod(self.cursor, self.cycle_samples)
            self._prepare(cycle)
            length = min(n - written, self.cycle_samples - offset)
            chunk = out[written:written + length]
            chunk.fill(0)
            self._copy_packet(chunk, offset, 0, self._basic)
            self._copy_packet(chunk, offset, self.location_offset_samples, self._location)
            self.cursor += length
            written += length
        return n
