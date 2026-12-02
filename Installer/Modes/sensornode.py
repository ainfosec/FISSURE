#!/usr/bin/env python3

# Default Sensor Node items for the installer GUI button and this headless mode
required_items = [
    # Core runtime
    "Misc. Dependencies",
    "fissure Commands",
    "Password Prompt Exceptions",
    "GNU Radio",
    "Scapy",
    "Wireshark",
    "Meshtastic",
    "Network Certificates",
    "Xpra",
    "gr-ainfosec",

    # Hardware
    "RTL-SDR",
    "LimeSDR",
    "BladeRF",
    "USRP X300 Series",
    "HackRF, gr-osmosdr",
    "8812au Driver",
    "Zigbee Sniffer",
    "fl2k",
    "Proxmark3",
    "PlutoSDR",
    "qFlipper",
    "Minicom",
    "PuTTY",

    # Out-of-tree modules
    "gr-acars-3.10ng",
    "gr-adsb",
    "gr-ais",
    "gr-aistx",
    "gr-bluetooth",
    "gr-clapper_plus",
    "gr-dect2",
    "gr-foo",
    "gr-fuzzer",
    "gr-garage_door",
    "gr-gsm",
    "gr-ieee802-11",
    "gr-ieee802-15-4",
    "gr-iridium",
    "gr-j2497",
    "gr-limesdr",
    "gr-mixalot",
    "gr-nrsc5",
    "gr-paint",
    "gr-rds",
    "gr-tpms",
    "gr-tpms_poore",
    "gr-X10",
    "gr-zwave_poore",

    # Flow graph compilation
    "Archive Flow Graphs",
    "Fuzzing Flow Graphs",
    "Inspection Flow Graphs",
    "IQ Flow Graphs",
    "Plugin Flow Graphs",
    "PD Flow Graphs",
    "Single-Stage Flow Graphs",
    "Sniffer Flow Graphs",
    "Standalone Flow Graphs",
    "TSI Flow Graphs",
    "Trigger Flow Graphs",

    # Sensor Node startup
    "Auto-Launch Sensor Node",

    # Drone Remote ID
    "OpenDroneID Core C",
    "dump3411",
]