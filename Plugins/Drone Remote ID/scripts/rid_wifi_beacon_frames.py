"""Synthetic ASTM Remote ID Wi-Fi Beacon frame construction (no hardware access).

The RadioTap + IEEE 802.11 Beacon is serialized explicitly so the same bytes
can be validated by the current rid_wifi_pcap parser before enabling injection.
The privileged sender uses the established FISSURE Base Scapy sendp mechanism.
"""
import re
import struct

from rid_odid_location import location_message

TEST_MAC = bytes.fromhex('025249440001')  # locally administered synthetic source
OUI = bytes.fromhex('fa0bbc')
INTERFACE = re.compile(r'^[A-Za-z0-9_.:-]{1,15}$')


def validate_id(value):
    uas_id = str(value).strip()
    try:
        encoded = uas_id.encode('ascii')
    except UnicodeEncodeError as exc:
        raise ValueError('Synthetic UAS ID must be ASCII') from exc
    if not 1 <= len(encoded) <= 20 or not encoded.startswith(b'SIM'):
        raise ValueError('Use a synthetic ASCII UAS ID starting with SIM (max 20 bytes)')
    return uas_id


def validate_channel(value):
    channel = int(value)
    # Conservative 2.4 GHz-only test channels; channel 6 is the default.
    if not 1 <= channel <= 11:
        raise ValueError('Wi-Fi Beacon lab TX supports channels 1–11 only')
    return channel


def validate_interface(value):
    interface = str(value or '').strip()
    if not INTERFACE.fullmatch(interface):
        raise ValueError('Set a valid Sensor Node Wi-Fi interface or an Action override')
    return interface


def basic_id_message(uas_id):
    identity = validate_id(uas_id).encode('ascii')
    return b'\x02\x12' + identity.ljust(20, b'\x00') + b'\x00' * 3


def message_pack(uas_id, location=None):
    """OpenDroneID v2 MessagePack: Basic ID, plus optional Location/Vector.

    Each 25-byte message is inside the same vendor-specific information element.
    The Location content is *self-reported synthetic* position data.
    """
    messages = [basic_id_message(uas_id)]
    if location is not None:
        location = bytes(location)
        if len(location) != 25 or location[0] != 0x12:
            raise ValueError('Expected a 25-byte OpenDroneID v2 Location/Vector message')
        messages.append(location)
    return bytes([0xf2, 25, len(messages)]) + b''.join(messages)


def beacon_frame(uas_id='SIM-FISSURE-01', channel=6, sequence=0, counter=0,
                 location=None):
    """Return Radiotap + Beacon with ASD-STAN vendor IE; no FCS.

    Synthetic Basic ID plus optional Location/Vector share one MessagePack.
    Sequence and vendor-message counters change on every transmission.
    """
    channel = validate_channel(channel)
    if not 0 <= int(sequence) <= 4095 or not 0 <= int(counter) <= 255:
        raise ValueError('Invalid Beacon sequence/counter')
    # 8-byte empty radiotap; target driver supplies any supported TX metadata.
    radiotap = b'\x00\x00\x08\x00\x00\x00\x00\x00'
    # FC=0x0080 Beacon, duration=0, DA=broadcast, SA/BSSID=synthetic MAC.
    header = (b'\x80\x00\x00\x00' + b'\xff' * 6 + TEST_MAC * 2 +
              struct.pack('<H', int(sequence) << 4))
    fixed = b'\x00' * 8 + struct.pack('<HH', 976, 0x0001)  # TSF, interval TU, ESS
    ssid = b'SIM-FISSURE-RID'
    elements = b'\x00' + bytes([len(ssid)]) + ssid
    elements += b'\x01\x04\x82\x84\x8b\x96'  # 1/2/5.5/11 Mbps basics
    elements += b'\x03\x01' + bytes([channel])
    vendor = OUI + b'\x0d' + bytes([int(counter)]) + message_pack(uas_id, location=location)
    if len(vendor) > 255:
        raise ValueError('Remote ID vendor element exceeds 802.11 IE length limit')
    elements += b'\xdd' + bytes([len(vendor)]) + vendor
    return radiotap + header + fixed + elements
