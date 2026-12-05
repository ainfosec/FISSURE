"""Rate-limited live BLE Basic ID and Location/Vector reporting via normal FISSURE callbacks.

Basic ID alone identifies a UAS; it does NOT provide position. Never infer
position from the receiving Sensor Node or give an unlocated Target coordinates.
"""
import asyncio
from datetime import datetime, timezone
import time
import uuid

from rid_ble_iq import FREQUENCIES_HZ
from rid_reporting import _callback
from rid_observations import maybe_float


def utc(epoch):
    return datetime.fromtimestamp(float(epoch), timezone.utc).isoformat().replace('+00:00', 'Z')


class LiveBLEReporter:
    def __init__(self, operation, detection_interval_s=5.0, target_interval_s=30.0):
        self.operation = operation
        self.detection_interval_s = float(detection_interval_s)
        self.target_interval_s = float(target_interval_s)
        self.ids = {}
        self.advertisers = {}
        self.location_interval_s = 1.0
        self.association_timeout_s = 60.0
        self.stats = {'detections_generated': 0, 'detection_callback_succeeded': 0,
                      'detection_callback_failed': 0, 'detection_callback_missing': 0,
                      'detections_throttled': 0, 'target_callback_succeeded': 0,
                      'target_callback_failed': 0, 'target_callback_missing': 0,
                      'targets_throttled': 0, 'basic_id_packets': 0, 'location_packets': 0,
                      'location_unassociated': 0, 'location_invalid': 0,
                      'location_associated': 0, 'location_updates_published': 0}

    @staticmethod
    def _advertiser(packet):
        mac = str(packet.get('advertiser_mac') or '').strip().lower()
        return (mac, str(packet.get('advertiser_address_type') or 'unknown')) if mac else None

    async def ingest(self, event):
        packet = event.get('packet') or {}
        if not packet.get('crc_ok') or self.operation._stop:
            return
        epoch = float(event.get('rx_time_unix') or time.time())
        observed = utc(epoch)
        now = time.monotonic()
        advertiser = self._advertiser(packet)
        if packet.get('message_type') == 'location':
            self.stats['location_packets'] += 1
            association = self.advertisers.get(advertiser)
            if association is None or now - association[1] > self.association_timeout_s:
                self.stats['location_unassociated'] += 1
                return
            uas_id = association[0]
            state = self.ids.get(uas_id)
            if state is None or state['advertiser_key'] != advertiser:
                self.stats['location_unassociated'] += 1
                return
            lat = maybe_float(packet.get('latitude'), -90, 90)
            lon = maybe_float(packet.get('longitude'), -180, 180)
            if not packet.get('position_valid') or lat is None or lon is None or (lat == 0 and lon == 0):
                self.stats['location_invalid'] += 1
                return
            self.stats['location_associated'] += 1
            state['count'] += 1
            state['last_seen'], state['last_epoch'] = observed, epoch
            state['last_location'] = {'latitude': lat, 'longitude': lon,
                                      'altitude_m': maybe_float(packet.get('altitude_m')),
                                      'speed_mps': maybe_float(packet.get('speed_mps'), 0, 254.25),
                                      'heading_deg': maybe_float(packet.get('heading_deg'), 0, 360),
                                      'vertical_speed_mps': maybe_float(packet.get('vertical_speed_mps'), -63, 63),
                                      'timestamp': observed,
                                      'raw_message_hex': str(packet.get('raw_message_hex') or '')}
            await self._target(uas_id, state, observed, now, location=state['last_location'])
            return
        uas_id = str(packet.get('id') or '').strip()
        if not uas_id or packet.get('message_type', 'basic_id') != 'basic_id':
            return
        self.stats['basic_id_packets'] += 1
        # Bound identity bookkeeping on noisy/corrupted or adversarial streams.
        if uas_id not in self.ids and len(self.ids) >= 1000:
            return
        state = self.ids.get(uas_id)
        if state is None:
            state = {'uas_id': uas_id, 'count': 0, 'first_seen': observed,
                     'last_seen': observed, 'first_epoch': epoch, 'last_epoch': epoch,
                     'advertiser_mac': str(packet.get('advertiser_mac') or ''),
                     'advertiser_key': advertiser, 'last_location': None,
                     'last_location_publish_mono': None,
                     'message_type': 'basic_id', 'raw_message_hex': str(packet.get('raw_message_hex') or ''),
                     'last_detection_mono': None, 'last_target_mono': None}
            self.ids[uas_id] = state
        if advertiser is not None:
            if advertiser not in self.advertisers and len(self.advertisers) >= 1000:
                self.advertisers = {key: value for key, value in self.advertisers.items()
                                    if now - value[1] <= self.association_timeout_s}
                if len(self.advertisers) >= 1000:
                    self.advertisers.pop(next(iter(self.advertisers)))
            self.advertisers[advertiser] = (uas_id, now)
            if state['advertiser_key'] != advertiser:
                state['last_location'] = None
                state['last_location_publish_mono'] = None
            state['advertiser_key'] = advertiser
            state['advertiser_mac'] = advertiser[0]
        state['count'] += 1
        state['last_seen'] = observed
        state['last_epoch'] = epoch
        if packet.get('raw_message_hex'):
            state['raw_message_hex'] = str(packet['raw_message_hex'])
        await self._detection(uas_id, state, packet, epoch, observed, now)
        await self._target(uas_id, state, observed, now)

    async def _detection(self, uas_id, state, packet, epoch, observed, now):
        op = self.operation
        if (state['last_detection_mono'] is not None and self.detection_interval_s and
                now - state['last_detection_mono'] < self.detection_interval_s):
            self.stats['detections_throttled'] += 1
            return
        self.stats['detections_generated'] += 1
        if op.detection_callback is None:
            self.stats['detection_callback_missing'] += 1
            return
        synthetic = uas_id.startswith('SIM-')
        label = uas_id if synthetic else 'RID ' + uas_id
        freq = FREQUENCIES_HZ[op.ble_channel]
        detection = {
            'kind': 'detection', 'event_type': 'detection',
            'detector': 'rid_ble_sdr_basic_id', 'detection_kind': 'remote_id_ble_basic_id',
            'event_uid': 'rid-ble-%s-%s' % (op.opid, self.stats['detections_generated']),
            'timestamp': epoch, 'observation_time': observed,
            'node_uid': op.node_uid, 'source_id': op.node_uid or 'sensor_node',
            'opid': op.opid, 'operation_id': op.opid,
            'protocol': 'Remote ID', 'transport': 'bluetooth_le_legacy_sdr',
            'ble_channel': op.ble_channel, 'frequency_hz': freq,
            'frequency_mhz': freq / 1e6, 'uas_id': uas_id,
            'advertiser_mac': state['advertiser_mac'], 'message_type': 'basic_id',
            'label': label, 'simulated': synthetic, 'location_valid': False,
            'location_semantics': 'not_provided_in_basic_id',
            'description': ('SIMULATED laboratory Bluetooth LE Remote ID Basic ID' if synthetic else
                            'CRC-valid Bluetooth LE Remote ID Basic ID; position not provided'),
        }
        try:
            await _callback(op.detection_callback, detection)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.stats['detection_callback_failed'] += 1
            op.logger.exception('BLE Remote ID Detection callback failed for %s', uas_id)
            return
        state['last_detection_mono'] = time.monotonic()
        self.stats['detection_callback_succeeded'] += 1

    async def _target(self, uas_id, state, observed, now, location=None):
        op = self.operation
        last = state['last_location_publish_mono'] if location is not None else state['last_target_mono']
        interval = self.location_interval_s if location is not None else self.target_interval_s
        if last is not None and interval and now - last < interval:
            self.stats['targets_throttled'] += 1
            return
        if op.target_callback is None:
            self.stats['target_callback_missing'] += 1
            return
        synthetic = uas_id.startswith('SIM-')
        target_id = 'tgt-' + str(uuid.uuid5(
            uuid.NAMESPACE_URL, 'fissure/rid/ble/%s/%s' % ('simulated' if synthetic else 'observed', uas_id)))
        patch = {
            'target_id': target_id, 'node_uid': op.node_uid, 'state': 'active',
            'simulated': synthetic,
            'classification': {
                'display_label': uas_id if synthetic else 'RID ' + uas_id,
                'selected_source': 'rid_ble_sdr_basic_id',
            },
            'identity': {'protocol': 'Remote ID', 'device_id': uas_id,
                         'subtype': 'Simulated UAS' if synthetic else 'Remote ID UAS'},
            'observation_summary': {'count': state['count'], 'first_seen': state['first_seen'],
                                    'last_seen': state['last_seen']},
            'description': ('Synthetic laboratory BLE Remote ID' if synthetic else 'Bluetooth LE Remote ID') +
                           ('; self-reported position, not RF geolocation' if state['last_location'] is not None
                            else '; no UAS location decoded'),
        }
        if location is not None:
            patch['location'] = {'lat': location['latitude'], 'lon': location['longitude'],
                                 'timestamp': location['timestamp'],
                                 'source': 'rid_simulated_reported' if synthetic else 'rid_live_reported'}
            if location['altitude_m'] is not None:
                patch['location']['alt'] = location['altitude_m']
        history = {'event': 'rid_target_updated' if state['last_target_mono'] is not None else 'rid_target_discovered',
                   'plugin': 'Drone Remote ID', 'action': 'rid_bluetooth_le_%s_receive' % op.radio,
                   'operation_id': op.opid, 'node_uid': op.node_uid,
                   'timestamp': observed, 'uas_id': uas_id, 'transport': 'bluetooth_le_legacy_sdr',
                   'simulated': synthetic, 'location_valid': location is not None}
        if location is not None:
            history['location_vector'] = dict(location)
        try:
            await _callback(op.target_callback, target_id=target_id, patch=patch, history_entry=history)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.stats['target_callback_failed'] += 1
            op.logger.exception('BLE Remote ID Target callback failed for %s', uas_id)
            return
        state['last_target_mono'] = time.monotonic()
        self.stats['target_callback_succeeded'] += 1
        if location is not None:
            state['last_location_publish_mono'] = state['last_target_mono']
            self.stats['location_updates_published'] += 1

    def summary(self):
        records = []
        for key, state in sorted(self.ids.items()):
            records.append({name: state[name] for name in (
                'uas_id', 'count', 'first_seen', 'last_seen', 'advertiser_mac',
                'message_type', 'raw_message_hex', 'last_location')})
        return dict(self.stats, detections_published=self.stats['detection_callback_succeeded'],
                    target_updates_published=self.stats['target_callback_succeeded'],
                    unique_ids=sorted(self.ids), observations=records,
                    detection_interval_s=self.detection_interval_s,
                    target_interval_s=self.target_interval_s,
                    location_interval_s=self.location_interval_s,
                    association_timeout_s=self.association_timeout_s)
