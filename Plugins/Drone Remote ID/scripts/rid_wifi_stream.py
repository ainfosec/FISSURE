"""Consume a bounded classic-PCAP byte stream from a monitor-mode capture tool.

The caller provides an asyncio StreamReader. This module does not configure
network interfaces, request privileges, or inject any wireless frames.
"""
import asyncio
import struct

from rid_wifi_pcap import PCAP_MAGIC, MAX_FRAME, SUPPORTED_LINK_TYPES, _timestamp, extract_wifi_beacons


async def _exact(reader, size, stopped, poll_seconds=0.25):
    """Read exactly size bytes without preventing cooperative FISSURE Stop."""
    while not stopped():
        try:
            return await asyncio.wait_for(reader.readexactly(size), timeout=poll_seconds)
        except asyncio.TimeoutError:
            continue
        except asyncio.IncompleteReadError as exc:
            if not exc.partial:
                raise EOFError("Capture stream closed") from exc
            raise ValueError("Truncated live PCAP stream") from exc
    return None


async def read_live_pcap(reader, stopped, max_packets=0):
    """Yield (timestamp, transmitter_mac, Remote ID MessagePack).

    Live tcpdump -w - produces classic PCAP. Packet count limits *captured*
    Beacon packets, not Remote ID payloads. 0 allows unlimited capture.
    """
    header = await _exact(reader, 24, stopped)
    if header is None:
        return
    if header[:4] not in PCAP_MAGIC:
        raise ValueError("Live receiver did not produce classic PCAP (header: %s)" % header[:4].hex())
    endian, timestamp_scale = PCAP_MAGIC[header[:4]]
    major, minor, _tz, _sigfig, snaplen, dlt = struct.unpack(endian + "HHIIII", header[4:])
    if major != 2 or dlt not in SUPPORTED_LINK_TYPES:
        raise ValueError("Live capture requires 802.11/radiotap PCAP, received link type %s" % dlt)
    if not (1 <= snaplen <= MAX_FRAME):
        raise ValueError("Unsafe live capture snaplen")
    packets_seen = 0
    while not stopped():
        if max_packets and packets_seen >= max_packets:
            return
        pkt_header = await _exact(reader, 16, stopped)
        if pkt_header is None:
            return
        seconds, fraction, incl_len, _orig_len = struct.unpack(endian + "IIII", pkt_header)
        if incl_len > snaplen or incl_len > MAX_FRAME:
            raise ValueError("Live capture frame exceeds limits")
        frame = await _exact(reader, incl_len, stopped)
        if frame is None:
            return
        packets_seen += 1
        timestamp = _timestamp(seconds + fraction / timestamp_scale)
        for mac, pack in extract_wifi_beacons(frame, dlt):
            yield timestamp, mac, pack
