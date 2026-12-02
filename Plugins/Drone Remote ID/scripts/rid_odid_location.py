"""Pure-standard-library OpenDroneID v2 Location/Vector test-message encoder.

Shared by Bluetooth SDR and Wi-Fi Beacon transmitters. All locations are
self-reported SYNTHETIC positions, not measured RF transmitter coordinates.
"""
import math
import struct


def location_message(latitude, longitude, altitude_m=35.0, speed_mps=4.0, heading_deg=90.0,
                     vertical_speed_mps=0.0):
    """25-byte ASTM F3411/OpenDroneID v2 Location/Vector test message.

    The fields follow OpenDroneID Core C encodeLocationMessage. Timestamp and
    unprovided fields remain unknown; coordinates and velocity are synthetic,
    self-reported values. The optional vertical speed uses signed 0.5 m/s units.
    """
    fields = (latitude, longitude, altitude_m, speed_mps, heading_deg, vertical_speed_mps)
    try:
        latitude, longitude, altitude_m, speed_mps, heading_deg, vertical_speed_mps = map(float, fields)
    except (ValueError, TypeError, OverflowError) as exc:
        raise ValueError('Location/Vector parameters must be numeric') from exc
    if any(not math.isfinite(v) for v in (latitude, longitude, altitude_m, speed_mps, heading_deg)):
        raise ValueError('Location/Vector parameters must be finite')
    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180) or (latitude == 0 and longitude == 0):
        raise ValueError('Enter explicit, valid synthetic coordinates (not 0,0)')
    if not -999.5 <= altitude_m <= 31767.5:
        raise ValueError('Altitude outside OpenDroneID encoded range')
    if not 0 <= speed_mps <= 254.25:
        raise ValueError('Speed outside OpenDroneID encoded range')
    if not 0 <= heading_deg <= 360:
        raise ValueError('Heading must be 0..360 degrees')
    if not -63.0 <= vertical_speed_mps <= 63.0:
        raise ValueError('Vertical speed exceeds signed BLE location encoding range')

    # Byte 1: status AIRBORNE=2 (high nibble), EW direction bit 1,
    # speed multiplier bit 0. Unknown accuracies are zero.
    heading = int(math.floor(heading_deg + .5)) % 360
    ew = int(heading >= 180)
    heading_byte = heading - 180 if ew else heading
    if speed_mps <= 63.75:
        mult = 0
        speed_byte = int(math.floor(speed_mps / .25 + .5))
    else:
        mult = 1
        speed_byte = min(255, int(math.floor((speed_mps - 63.75) / .75 + .5)))
    lat_enc = int(math.copysign(math.floor(abs(latitude * 1e7) + .5), latitude))
    lon_enc = int(math.copysign(math.floor(abs(longitude * 1e7) + .5), longitude))
    alt_enc = int(math.floor((altitude_m + 1000) / .5 + .5))
    vertical_enc = int(math.copysign(math.floor(abs(vertical_speed_mps) / .5 + .5),
                                    vertical_speed_mps))
    # Byte 0, status/flags, heading, horizontal/vertical speed; lat/lon;
    # unknown barometric altitude; geodetic altitude; unknown height;
    # unknown accuracy; unknown timestamp (0xffff); reserved zeros.
    msg = struct.pack('<BBBBbiiHHHBBHBB',
                      0x12, 0x20 | (ew << 1) | mult, heading_byte, speed_byte, vertical_enc,
                      lat_enc, lon_enc, 0, alt_enc, 0, 0, 0, 0xffff, 0, 0)
    if len(msg) != 25:
        raise AssertionError('OpenDroneID Location/Vector must be 25 bytes')
    return msg


