#!/usr/bin/env python3
"""Privileged Wi-Fi Beacon injector, following Base/scripts/scapy_send.py.

Uses the SAME sudo /usr/bin/python3, Scapy RadioTap and sendp (Layer 2) approach
as Base's existing transmit Action. No interface commands here: the parent
operation owns monitor mode, channel tuning and restoration.
"""
import argparse
import os
from pathlib import Path
import sys
import time

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
from rid_wifi_beacon_frames import beacon_frame, validate_channel, validate_id, validate_interface
from rid_flight_path import FlightPath, validate_flight_plan
from rid_odid_location import location_message


def _enabled(value):
    if isinstance(value, bool):
        return value
    if str(value).lower().strip() in ('1', 'true', 'yes', 'on'):
        return True
    if str(value).lower().strip() in ('0', 'false', 'no', 'off'):
        return False
    raise ValueError('Transmit Location/Vector must be true or false')


def _flight(args):
    include_location = _enabled(getattr(args, 'include_location', False))
    mode = str(getattr(args, 'trajectory_mode', 'static')).strip().lower()
    if mode != 'static' and not include_location:
        raise ValueError('Moving trajectories require Transmit Location/Vector=true')
    if not include_location:
        return None
    plan = validate_flight_plan(mode=mode,
        latitude=getattr(args, 'latitude', 40.722),
        longitude=getattr(args, 'longitude', -74.020),
        altitude_m=getattr(args, 'altitude_m', 35.0),
        speed_mps=getattr(args, 'speed_mps', 4.0),
        heading_deg=getattr(args, 'heading_deg', 90.0),
        circle_radius_m=getattr(args, 'circle_radius_m', 60.0),
        waypoints=getattr(args, 'waypoints', ''))
    return FlightPath(plan)


def send_loop(args, sender, clock=time.monotonic, sleeper=time.sleep):
    """Inject one new Beacon per interval, checking Base-style stop file."""
    flight = _flight(args)
    sent = 0
    began = clock()
    next_at = began
    print('READY\t%s' % args.interface, flush=True)
    while not args.count or sent < args.count:
        if os.path.exists(args.stop_file):
            print('STOPPED\t%d' % sent, flush=True)
            return 0
        if args.duration_s and clock() - began >= args.duration_s:
            break
        location = None
        if flight is not None:
            position = flight.at(max(0.0, clock() - began))
            location = location_message(position['latitude'], position['longitude'],
                                        position['altitude_m'], position['speed_mps'],
                                        position['heading_deg'], position['vertical_speed_mps'])
        frame = beacon_frame(args.uas_id, args.channel, sent % 4096, sent % 256,
                             location=location)
        sender(frame, args.interface)
        sent += 1
        print('SENT\t%d' % sent, flush=True)
        next_at += args.interval_s
        # Check the stop file at 50ms intervals, as Base's Scapy helper does.
        while clock() < next_at:
            if os.path.exists(args.stop_file):
                print('STOPPED\t%d' % sent, flush=True)
                return 0
            sleeper(min(0.05, max(0.0, next_at - clock())))
    print('DONE\t%d' % sent, flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--interface', required=True)
    parser.add_argument('--channel', type=int, default=6)
    parser.add_argument('--uas-id', default='SIM-FISSURE-01')
    parser.add_argument('--include-location', default='true', choices=('true','false'))
    parser.add_argument('--trajectory-mode', default='static',
                        choices=('static','straight','circle','waypoints'))
    parser.add_argument('--latitude', type=float, default=40.722)
    parser.add_argument('--longitude', type=float, default=-74.020)
    parser.add_argument('--altitude-m', type=float, default=35.0)
    parser.add_argument('--speed-mps', type=float, default=4.0)
    parser.add_argument('--heading-deg', type=float, default=90.0)
    parser.add_argument('--circle-radius-m', type=float, default=60.0)
    parser.add_argument('--waypoints', default='')
    parser.add_argument('--interval-s', type=float, default=1.0)
    parser.add_argument('--duration-s', type=float, default=30.0)
    parser.add_argument('--count', type=int, default=0)
    parser.add_argument('--stop-file', required=True)
    args = parser.parse_args()
    try:
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            raise RuntimeError('Requires the existing FISSURE sudo -n /usr/bin/python3 exception')
        args.interface = validate_interface(args.interface)
        args.channel = validate_channel(args.channel)
        args.uas_id = validate_id(args.uas_id)
        _flight(args)  # validate *before* any privileged injection
        if not (0.1 <= args.interval_s <= 60 and 0 <= args.duration_s <= 86400
                and 0 <= args.count <= 100000):
            raise ValueError('Invalid Beacon interval/duration/count')
        from scapy.all import RadioTap, sendp
        def send(frame, interface):
            # Match Base scapy_send: sendp(RadioTap, iface, count=1).
            sendp(RadioTap(frame), iface=interface, count=1, verbose=False)
        return send_loop(args, send)
    except Exception as exc:
        print('ERROR\t%s: %s' % (type(exc).__name__, exc), flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
