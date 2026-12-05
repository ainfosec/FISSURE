# Drone Remote ID — Development version 1.0

Phase 1 originally delivered **two software-only Actions**:

- `rid_simulate`: generates simulated drone observations, FISSURE Detections, optional Targets, and a managed Artifact.
- `rid_observation_replay`: consumes a **node-local JSONL file** in the explicit `fissure.rid.simulated_observation.v1` test schema and reports those observations through the same normalization, Detection, Target, and Artifact path.

**The Phase 1 Actions do not receive or transmit RF.** The replay Action does **not** decode ASTM F3411 frames, PCAP, or IQ. It deliberately rejects unmarked/unknown JSON formats and treats all accepted records as synthetic. No over-the-air RF transmissions are made.

## Test data

The `resources/` directory includes the earlier standalone FISSURE test-kit fixtures:

- `nominal.jsonl` — two moving simulated drones;
- `duplicate.jsonl` — repeated reports over differing transports, logically deduplicated while both raw observations are retained;
- `missing.jsonl` — missing coordinates (not set to 0,0).

These are **synthetic, already-decoded observations**, not real PCAP captures. They are not in dump3411's native output schema. Real receiver adapters will be developed only after verification of the third-party software on the target Sensor Node.

## Action setup

1. Install the directory under `FISSURE/Plugins/Drone Remote ID/` using FISSURE's normal plugin deployment workflow.
2. For `rid_simulate`, choose 2 drones and the default 20 position updates (about 10 seconds). This works without SDR/Bluetooth hardware.
3. For `rid_observation_replay`, enter the **absolute Sensor Node path** to `Plugins/Drone Remote ID/resources/nominal.jsonl` or either of the other resources. The path is resolved on the executing Sensor Node, not the Dashboard machine.
4. Inspect Detections, Targets (prefixed `SIM`), and the Artifact summary/CSV/JSONL. Do not mistake the simulated positions for RF-derived locations.
5. Stop a long simulation and verify that FISSURE stops the specific Operation ID; other Actions should remain running.

The two Phase 1 Actions have no hardware filter; the live Wi-Fi Beacon Receive Action requires a configured `802.11x Adapter`. Future Bluetooth/Wi-Fi/SDR Actions will use exact FISSURE hardware types and the existing runtime resource locking conventions.

## Action dependency preflight

Run Actions on the Sensor Node with the required hardware and software installed. A blank Wi-Fi interface uses the Node's configured default; if no default exists or the selected interface is absent, the Action fails with an actionable status before taking the plugin interface lock or changing monitor mode. Check `iw dev` on that Node and correct its hardware configuration or Action override. Wi-Fi RX and PCAP replay verify the native decoder can launch, including its shared-library dependencies. Wi-Fi TX verifies its sender and Scapy in the existing system-Python privilege context before changing the adapter. Bluetooth Receive checks its isolated Python environment and dump3411 imports before scanning. Missing optional dependencies do not prevent unrelated Actions from running. `python3 setup.py check` is informational; it does not install dependencies or certify every hardware Action.

## Development validation

```bash
cd 'Plugins/Drone Remote ID'
python3 -m unittest discover -s tests -v
python3 setup.py check
```

These unit tests use a small mocked FISSURE Operation/Artifact harness. **They do not establish real Dashboard, Sensor Node, or hardware integration.** Test the actual FISSURE plugin path on Ubuntu 20.04 before treating this draft as release-ready.

## Backend roadmap (not implemented)

1. Verify upstream OpenDroneID Core C tests on Ubuntu 20.04 (independent library validation).
2. Define/test packet and PCAP decoding into the shared observation model using verified upstream backends.
3. Add normal Bluetooth receiver/transmitter with hardware filtering (internal USB controllers), test on Ubuntu 24.04 laptop.
4. Add monitor-mode Wi-Fi receive and optional transmit when driver capabilities permit.
5. Evaluate HackRF and B210 IQ/SDR receive/transmit with the chosen PHY implementation; isolated B210 loopback as feasible.
6. Optionally support CatSniffer V3.1 with Sniffle; it is **not** a standard required dependency.

The third-party dump3411 receiver currently targets Python 3.10+. Ubuntu 20.04's Python 3.8.10 should remain untouched. A dedicated interpreter environment will be considered only if required by a verified receiver path.

## Phase 1 reporting behavior (2026-11-17 validation update)

- Default Replay Gap is 0.25 s instead of 0; Simulate defaults to 20 updates per drone so the Running/Stop states are observable.
- One Detection is emitted when a synthetic drone is first observed, not on every position update. Target positions are published at most once per second per drone, plus a final position flush at completion or Stop.
- All normalized accepted observations, including duplicate transport observations, are retained in JSONL Artifacts. Summary and metadata include emitted Detection and Target update counts.
- Stop is checked between observations and during paced waits. The Dashboard may still show queued events briefly after completion; this is not proof that the Action is still running.
- The Sensor Node-wide status legitimately becomes Idle when the last Action has completed. Use the Action's per-operation lifecycle status for running/stopped/completed state.

Version remains 1.0. No FISSURE core changes are required.

## Phase 2 — Wi-Fi Beacon PCAP protocol replay (development, version remains 1.0)

This release adds `rid_wifi_pcap_replay`, a distinct offline Action that accepts a
**classic PCAP or PCAPNG** containing 802.11 Wi-Fi Beacon Remote ID packets. It does not use
SDR hardware and does not transmit RF. The existing synthetic JSONL and Simulate
Actions remain unchanged for operator use.

Protocol separation:

1. `scripts/rid_wifi_pcap.py` extracts Remote ID message packs from IEEE 802.11
   Beacon vendor IEs (ASD-STAN/Parrot OUI, app code 0x0d) in PCAP DLT 105 and
   radiotap DLT 127. No Python packages are required.
2. `scripts/rid_odid_decode.c` is a small command-line bridge that calls
   **OpenDroneID Core C** for actual ASTM message decoding. The bridge must be
   built on the Sensor Node after the upstream library was built there.
3. `rid_wifi_pcap_replay` feeds messages to the decoder, normalizes accepted
   output, and reuses the same rate-limited Detection/Target/Artifact reporting.

Use the separately provided *Phase 2 installation and testing text file* for
exact build instructions. The C library integration has not been tested on the
user's machine yet. The repository's sample PCAP is a useful next validation.

Supported capture formats are classic PCAP and PCAPNG Enhanced Packet Blocks for Wi-Fi Beacon. **BLE captures,
Wi-Fi NAN, raw IQ and live receiver feeds are not yet supported** by this Action.
This limitation avoids falsely claiming a packet decoder for unsupported formats.

`Capture Origin` defaults to `test`: even valid encoded messages are displayed as
SIM and are labeled simulated in the saved evidence. Choose `recorded` only for
actual recorded RF captures; the decoded position is still **self-reported by the
transmitter, not RF geolocation**, and the Action remains offline replay.

Only a packet/pack containing a Basic ID is converted to a tracked observation;
location-only or otherwise unusable packets are counted as rejected, rather than
being associated with an invented transmitter identity. Track continuity across
separate partial-message beacons is left for a future verified receiver backend.

The included automated tests use a deliberately mocked decoder to validate
PCAP extraction, lifecycle, Stop behavior, origin markings and Artifact behavior.
These tests are not a substitute for running the built C helper on a reference
capture. No FISSURE core changes or extra Python installation are required.

### Phase 2 capture compatibility patch (2026-11-17)

`rid_wifi_pcap_replay` accepts classic PCAP and PCAPNG Enhanced Packet Blocks
with 802.11 or radiotap interfaces. A GitHub HTML download is diagnosed
explicitly rather than being confused with PCAPNG. Restart FISSURE after
installing an updated plugin ZIP so Python does not retain older reporting
modules. No core changes or new Python dependencies are required.


PERSISTENT DECODER (Phase 2 maintenance, 2026-11-17)
---------------------------------------------------
A compiled rid_odid_decode is a host-specific ELF linked to the installed
OpenDroneID Core C shared library. DO NOT bundle it in the cross-platform ZIP.

One-time migration on the Ubuntu 20.04 Sensor Node BEFORE replacing the
currently working plugin folder:

    cd "$HOME/FISSURE/Plugins/Drone Remote ID"
    python3 setup.py install

If using an older plugin setup.py that does not preserve the binary, do this
instead (also works with the new plugin):

    mkdir -p "$HOME/.local/share/fissure/drone_remote_id/bin"
    install -m 755 "scripts/rid_odid_decode" \
      "$HOME/.local/share/fissure/drone_remote_id/bin/rid_odid_decode"

The Remote ID Wi-Fi PCAP Replay Action now defaults to the persistent binary.
The optional Decoder Executable field still accepts any node-local absolute
path. With no override, legacy plugin-local builds remain supported.

Verify after upgrading:

    cd "$HOME/FISSURE/Plugins/Drone Remote ID"
    python3 setup.py check
    "$HOME/.local/share/fissure/drone_remote_id/bin/rid_odid_decode" </dev/null

If the decoder is absent or not executable, the Action reports an actionable
error to FISSURE and exits with a failed Operation state. FISSURE's existing
Sensor Node finalizer handles cleanup. Do not confuse a temporary Idle
status or an unselected node in Tactical with a crashed Sensor Node.
The shared libopendroneid.so must remain installed and loadable; for a
runtime-link failure, the Operation reports the decoder's stderr text.


## Phase 3 — Wi-Fi Beacon receive (Airodump-ng backend, version 1.0)

**Current behavior:** `rid_wifi_beacon_receive` uses FISSURE's existing WiFi
plugin capture tool and privileged-command arrangement: `sudo -n airodump-ng`,
with `sudo -n pkill` for capture shutdown. The WiFi plugin uses CSV for BSSID
analysis; Remote ID needs the full 802.11 Beacon vendor IE payload, so
Airodump-ng writes a classic PCAP using `--output-format pcap --beacons`.
The `--beacons` flag matters: all repeated beacons must be retained to see
changing drone telemetry; default Airodump behavior may save only one per AP.

The Action reads the configured 802.11x Adapter via the same
`get_default_wifi_interface` helper as the WiFi plugin. Its hardware filter
requires `802.11x Adapter`. The existing guarded Wi-Fi monitor helper retains
WiFi's monitor-subinterface-first/managed-interface fallback semantics, with
additional safety checks after asynchronous command timeouts. If a network
configuration command becomes stuck, no additional interface commands are
attempted. A driver can still hang inside the kernel; this is not a guarantee.

Airodump-ng performs native channel selection (`--channel`), with default
channel 6 and duration 15 seconds. The Operation tails the resulting growing
`-01.cap` file without rereading previously processed packets, passing 802.11
Beacon Remote ID MessagePacks to the persistent `rid_odid_decode` C helper.
No `tcpdump`, TShark, `setcap`, Python 3.11, or FISSURE core change is required.

Each run writes only to a dedicated temporary capture directory. The raw PCAP
is deleted after confirmed capture-process shutdown; normalized observations
are retained as an Artifact when enabled. A 256 MiB raw-capture limit avoids
unbounded disk growth during continuous operation. If a privileged capture
process cannot be stopped, the Operation does not restore the interface while
its state is uncertain.

**Validation status:** local mocked tests of the process interface, PCAP
parsing, Stop, cleanup, and no-permission behavior passed. Actual
Airodump-ng reception and driver behavior on Ubuntu 20.04 remain unverified.
Do not infer successful hardware validation from unit tests. For the initial
hardware check, use a short fixed-channel capture with no drone required.


## Phase 4 — Bluetooth receive (experimental, version 1.0)

Action `rid_bluetooth_receive` monitors the selected BlueZ controller (`hci0`,
`hci1`, etc.) for Remote ID BLE advertisements. The receiver uses the
**standalone BLE decoder and Tracker from dump3411**, not the dump3411 service
or its Wi-Fi backend. A managed subprocess runs the decoder under an installed
Python 3.10+ runtime and sends JSONL observations to the normal FISSURE
ObservationReporter. No radio transmission occurs.

This Action is hardware-filtered to configured `Computer` devices until
FISSURE has a dedicated Bluetooth Controller type. No FISSURE core changes are
needed for this development phase. The selected controller is resolved from an
operator-visible `hciX` parameter, not an SDR/Wi-Fi interface. It does not
change interface modes, invoke `sudo`, manipulate `rfkill`, or manage Wi-Fi.
The Bleak/BlueZ scanner applies a generic LE discovery filter with an empty
pattern and duplicate-data reporting to detect non-discoverable broadcasts
without restricting reception to a known device address. This works with
ordinary BlueZ controllers and virtual `hciX` controllers; provisioning an
optional CatSniffer/Catnip VHCI bridge is external to this plugin.

**Ubuntu 20.04 remains on Python 3.8.10.** This new Action is intended for the
Ubuntu 24.04 laptop or a separately provisioned Python >=3.10 environment on
other supported Sensor Nodes. Existing Wi-Fi Actions still run on 20.04 and
require no Bluetooth tools. The backend is optional and installed separately
into `~/.local/share/fissure/drone_remote_id` on each Bluetooth-capable node.

Live Bluetooth reception has been demonstrated on an Ubuntu 24.04 internal
controller and through a CatSniffer v3.1 running Sniffle/Catnip VHCI on `hci1`.
The generic LE discovery filter returned 508 `0xFFFA` advertisements in a
15-second Bleak test. The operator subsequently confirmed end-to-end FISSURE
Detections and repeated Target updates (approximately 1 Hz), with clean Stop
behavior on the CatSniffer path. This validates the specific tested receive
chain, not exhaustive BLE channel or Remote ID technology coverage. Mock tests
also cover controller selection, upstream feed normalization, subprocess Stop,
callback reporting, and Artifact creation.

Bluetooth 5 coded-PHY/extended-advertising coverage remains a separate follow-on
capability. Independent SDR BLE transmit/receive Actions are documented below.

### Phase 5A — Offline BLE Remote ID IQ stimulus

`rid_ble_iq_generate` generates a synthetic Bluetooth LE 1M advertising waveform,
carrying a marked OpenDroneID Basic ID. It uses the documented BLE advertising
preamble/access address, ADV_NONCONN_IND framing, CRC24/BLE, data whitening,
and Gaussian FSK at 4 MS/s. Select channel 37 (2402 MHz), 38 (2426 MHz), or
39 (2480 MHz). The generated `.cf32` IQ, JSON manifest, and `.sigmf-meta`
are saved as a FISSURE Artifact. No RF hardware is activated and no
Detection/Target is created, since the stimulus is not a received observation.

This is a first step toward controlled B210 transmit/receive loopback and
HackRF transmit/receive. *Over-the-air Bluetooth interoperability is not yet
verified*, and this release does not include a transmitter or SDR decoder.
Only use the waveform in a properly attenuated conducted or shielded lab setup
once a hardware TX Action has been validated.

### Phase 5B — USRP B210 conducted BLE IQ loopback (experimental)

`rid_b210_loopback` is hardware-filtered to `USRP B2x0`, and selects the
node-configured USRP serial the same way as the AIS B210 Actions. The Operation
first generates synthetic, self-checked BLE 1M Basic ID IQ, then runs **one
finite UHD TX/RX flowgraph** with TX/RX -> **externally attenuated cable** ->
RX2, and finally decodes the **recorded RX IQ** in a separate process.

**Do not connect TX/RX to RX2 directly. Do not attach antennas or transmit
outdoors for this experiment.** Verify the B210's allowable receive power and
the attenuation/power budget physically before enabling TX. Software cannot
check whether the RF path is properly attenuated or shielded. Only generated
identifiers beginning `SIM` are accepted; the Action does not emit misleading
live drone Targets for the Basic ID-only packet.

The generated test signal stays at 4 MS/s on BLE channel 37, 38 or 39. `tx_gain`
and `rx_gain` are separate B210 gains (defaults: 30 and 35 dB, respectively).
No fixed transmit/receive antenna changes are made outside the private GNU Radio
helper; it selects B210 TX/RX and RX2 just like AIS's loopback. No new FISSURE
core code, sudo rules, or Python interpreter changes are needed.

The three separate Artifacts distinguish (1) a verified **offline stimulus**,
(2) a **recorded RF IQ capture**, and (3) the **independent packet validation
result**. The final validation state is `rf_crc_verified`,
`rf_burst_only_no_crc`, `no_detectable_rf_burst`, `stopped`, or an error. A
successful capture alone is *not* reported as confirmed BLE decoding. Packet
recovery handles BLE legacy advertising at a fixed 4 MS/s, not arbitrary BLE
traffic, Bluetooth 5 extended advertisements, or Wi-Fi. The decoder is
experimental and may need synchronization refinements after the first B210
captures.

The helper follows the AIS B210 pattern: one UHD flowgraph, staged RX capture
file, finite TX, bounded child execution, status feedback, and stop signaling.
Only local/mock unit tests were run during packaging. Real B210 RF operation
and BLE interoperability have **not** been verified. See the separate Phase 5B
installation/testing file for safe probe and hardware setup.


## Phase 5C — Bluetooth LE 1M cross-SDR lab test (pre-release v1.0)

New Actions (conducted RF, no antennas):


### Independent Bluetooth LE SDR Actions (Phase 5C revision)

- `rid_bluetooth_le_b210_transmit`: synthetic BLE 1M Basic ID TX on a B210 **only**; repeat the generated IQ for the selected number of seconds or until Stop. For authorized conducted/shielded tests; no antennas.
- `rid_bluetooth_le_b210_receive`: B210 **only** 4 MS/s capture on selected BLE advertising channel; choose TX/RX or RX2. Saves IQ and attempts independent CRC-valid Basic ID decoding; new IDs can generate Detections without invented locations.
- `rid_bluetooth_le_hackrf_transmit`: synthetic BLE 1M Basic ID TX on a HackRF **only**, with RF amplifier disabled; no paired B210 needed.
- `rid_bluetooth_le_hackrf_receive`: HackRF **only** receive, saves bounded IQ and attempts BLE Basic ID decoding with independent CRC checks.

Each Action requires only the selected configured SDR and uses its own Operation.
B210 Loopback stays separate as `rid_bluetooth_le_b210_loopback`; there are no paired B210/HackRF Actions.
For a two-radio test, start the receiver Action first, then the transmitter Action independently, using matched channel and appropriate RF attenuation.
RX is a bounded 0.5–3.0 second snapshot in this phase (at 4 MS/s up to 96 MB); continuous scanning and automatic frequency hopping are not yet claimed.
TX generates synthetic Basic ID only; it does not demonstrate standards-compliant Bluetooth advertising interoperability with commercial devices.


## Phase 5C streaming RX update

`rid_bluetooth_le_b210_receive` and `rid_bluetooth_le_hackrf_receive` now stream directly from GNU Radio into a bounded in-memory BLE 1M decoder. They do **not** write/capture IQ files or perform offline IQ post-processing. `duration_s=0` listens until Stop. Only small live observation messages and a JSON summary Artifact are produced. BLE 1M primary advertising channel selection is fixed per Action (37, 38, or 39). A single-channel receiver can miss advertisements on the other channels. Bluetooth 5 extended/coded advertising is not supported by these SDR Actions. B210 loopback remains a separate, deliberately finite laboratory IQ test.

## Phase 5C: Ubuntu 20.04 HackRF streaming receiver compatibility

- HackRF Bluetooth LE Receive uses native `hackrf_transfer -r /dev/stdout` instead
  of the GNU Radio `gr-osmosdr` receive source; it does not create RX IQ files.
- B210 Receive continues to use GNU Radio/UHD. Both reuse the bounded
  in-memory packet decoder and report CRC-valid Basic IDs as Detections.
- RX JSON summary now includes approximate sample amplitude, samples seen,
  dropped blocks and candidate bursts to diagnose no-detection runs.
- The change is untested on physical radios; no GNU Radio or OS packages
  should be removed/reinstalled to test it.
- For independent B210 RX, select the antenna **matching the physical cable**:
  TX/RX is the Action default, while the B210 lab loopback used RX2.

## Phase 5D — Live BLE SDR reporting and controlled TX cadence (2026-11-18)

Historical development notes; the later Location/Vector section describes the current SDR receiver.

- B210/HackRF standalone BLE Receive report CRC-validated Basic ID packets into
  FISSURE through the Sensor Node's normal Detection and Target patch callbacks.
  A new ID triggers immediate discovery; repeat Detection handoffs are limited
  to one per 5 seconds per ID; identity-only Target refreshes are limited to
  one per 30 seconds per ID. These are callback handoffs, not confirmation
  that downstream Dashboard rows were rendered.
- Basic ID alone has no UAS location. Target identity records deliberately
  contain no location, and Detections have `location_valid:false`. The map must
  not invent drone coordinates from the Sensor Node's GPS position.
- RX summary Artifacts contain per-ID observations, callback success/failure,
  throttling statistics, signal-health counts, and decoded Basic ID evidence.
  Receive continues in bounded memory with no IQ recordings.
- HackRF TX defaults to one synthesized Basic ID advertisement every 1000 ms,
  produced by repeating a one-second IQ cycle with one active frame and silence.
  This is laboratory test pacing, not a complete standards-compliant Remote ID
  broadcast (Location/System payloads are not included).
- USRP standalone RX antenna remains `TX/RX` by default. The standalone B210
  loopback keeps its separate `RX2` port configuration.
- For TX use only conducted RF paths with verified attenuation or appropriate
  RF-shielded test setups, not freely radiated synthetic Remote ID broadcasts.
- The Ubuntu 24.04 internal Bluetooth controller Action remains untested and
  deferred until the user moves their equipment.

### Phase 5E — Live SDR receiver buffering and diagnostics (2026-11-18)

The B210 BLE streaming receiver now uses 65,536-sample chunks and a bounded
32-block in-memory queue (16 MiB maximum queued IQ), instead of the original
16,384-sample/16-block queue (~2 MiB). This accommodates scheduler bursts
without recording IQ, and reduces Python block-handling overhead. The live
decoder resets its boundary **only when the next accepted block follows a
real dropped-sample gap**, rather than as soon as the producer notices any
drop. Both B210 GNU Radio and native HackRF streaming receive share the
queue improvement. All existing actions, RF parameters, and publication rate
limits are unchanged.

RX summary JSON now includes `iq_samples_dropped`, `iq_samples_decoded`,
`queue_peak_blocks`, `queue_capacity_blocks`, `queue_block_samples`,
`stream_discontinuities`, `duration_actual_s`, and the selected B210
`rx_gain_db` / `rx_antenna`. `sample_blocks_dropped` is retained for
compatibility, but is not a reliable loss percentage across differing block
sizes. The receiver's hardware demodulation and real-world packet recovery
still require validation. No framework changes are included.

### Phase 5F — B210 independent receive gain range

`rid_bluetooth_le_b210_receive` now offers 0–76 dB B210 RX gain (55 dB default), matching the documented UHD receive frontend range. Check the specific radio's `uhd_usrp_probe` output if the installed driver reports a different range. Other gain controls and the deliberately bounded conducted-only loopback are unchanged.

### Phase 5G — Unit-normalized BLE TX waveform

- Generated BLE 1M GFSK samples are constant-envelope, unit-magnitude (`|I+jQ|≈1.0`), rather than 0.25 magnitude. Inter-advertisement silence remains zero.
- Independent HackRF/B210 TX and legacy B210 conducted loopback use a direct GNU Radio file-source-to-hardware-sink connection, without the former 0.15 digital multiplier. There are no additional software attenuation stages in the TX paths.
- Hardware TX gain remains operator-controlled. This is digital full scale (0 dBFS), **not** a power calibration; it increases active IQ amplitude approximately 28.5 dB versus Phase 5F at the same radio gain.
- An unattenuated coaxial connection from HackRF TX to B210 RX must **not** be used. Verify the conducted RF power budget and suitable external attenuation before transmitting. This patch was validated offline, not on hardware.


## Phase 5H — HackRF LO-offset BLE transmission (2026-11-24)

Independent **HackRF Bluetooth LE Transmit** now has `HackRF TX LO Offset (kHz)`:
0, 250, 500, 750 or **1000 (default)**. To avoid the transmitter LO spur
sitting directly on the intended BLE center frequency, the HackRF is tuned
below the advertised frequency and a GNU Radio complex rotator moves the
modulated packet back onto the selected BLE advertising channel. This is a
unity-magnitude frequency translation, NOT a gain reduction. For example:
BLE channel 38 remains at 2426 MHz; with 1000 kHz offset, the HackRF's
hardware LO is 2425 MHz. A continuous carrier at 2425 MHz may still be
visible from TX hardware leakage, but it is distinct from the BLE signal.
Select 0 kHz to compare the previous center-tuned behavior.

**Zero IQ is not hardware RF-off.** The Action still streams one short normalized
BLE packet followed by zero IQ per cycle; it cannot guarantee that analog
hardware leakage vanishes between packets. The generated stimulus manifest now
reports exact packet samples, zero samples, and duty cycle. The helper checks
that HackRF accepted 4 MS/s where the gr-osmosdr API permits readback, and
records both the HackRF LO and intended BLE frequency in the TX summary.

No modifications were made to independent B210 transmit, B210/HackRF receive,
B210 loopback, or framework callbacks. Live RX remains memory-only. The PHY,
packet CRC/whitening, and 1-Hz default advertising cycle are unchanged.

Test in the time/frequency GUI using the receiver centered on the BLE channel
at 4 MS/s. In the frequency domain, the expected wanted burst is at 0 Hz and
possible HackRF LO leakage is at -1 MHz (default offset). Compare 0 kHz and
1000 kHz modes at fixed hardware gains. In a broadband unfiltered time sink,
leakage may still appear continuous. Never treat a synthetic report of TX as
independent verification of its over-the-air quality or power.


## Phase 5I — independent Wi-Fi Beacon injection + receive hardware test

- `rid_wifi_beacon_transmit`: requires a configured `802.11x Adapter`, uses the
  Sensor Node default Wi-Fi interface or an Action override, and constructs
  synthetic Basic ID OpenDroneID MessagePacks inside 802.11 Beacon vendor IEs.
  (The original Basic-ID-only TX behavior was extended in Phase 5O.)
- Frames are sent using Scapy `sendp()` over monitor-mode Wi-Fi, with the
  existing Base plugin's `sudo -n /usr/bin/python3` model. No new privileged
  binaries, sudoers exceptions, or monitor-mode commands are introduced.
- Uses the existing `rid_wifi_monitor.WiFiMonitorSession` (same WiFi plugin
  `iw`/`ip` conventions) for both TX and RX; the existing receiver continues
  to use `airodump-ng --beacons --output-format pcap` plus OpenDroneID C.
- A per-interface advisory lock prevents *Drone Remote ID* TX and RX Actions
  from configuring the same adapter simultaneously. This does not protect
  against other Wi-Fi applications and is not a global framework lock.
- Use two distinct configured interfaces: e.g., TX on your second adapter via
  the Action override; RX on the first adapter. Both use Wi-Fi channel 6.
- Injection support is driver-specific. A successful Scapy `sendp()` call
  does not guarantee on-air transmission; validate with the RX Artifact.
- A TX summary JSON Artifact reports the emitted Beacon count. No IQ is captured
  and no genuine UAS identifier or coordinates are generated. Phase 5O now
  allows synthetic/self-reported coordinates in addition to Basic ID.
- The compiled `rid_odid_decode` remains persistent and is not shipped in ZIP.

## Phase 5J — independent Wi-Fi resource initialization (2026-11-24)

Fix two-interface Wi-Fi TX/RX startup without changing FISSURE's resource
manager. The Sensor Node's `Operation` superclass prepares resources during
`super().__init__()`. In Phase 5I, the Wi-Fi Actions set `resource_args`
*after* that call, accidentally reserving the shared generic `/tmp/alfa.lock`
for both adapters and rejecting the second Action before it could run.

Both `rid_wifi_beacon_receive` and `rid_wifi_beacon_transmit` now set their
validated/configured `wifi_interface` and `resource_args` **before** calling
the superclass. FISSURE consequently assigns adapter-specific resource locks
(e.g. `/tmp/alfa_wlx00c0caafc930.lock` and
`/tmp/alfa_wlx00c0caafc91e.lock`), allowing independent Actions on separate
Wi-Fi interfaces while preventing concurrent resource allocation for the
same interface. The existing in-plugin `WiFiInterfaceLock` remains active.

The Sensor Node's *pre-initialization* `Plugin operation resources` diagnostic
still calls `get_resources()` without parameters and may display an empty
serial. The subsequent `Resources defined` and `Allocated resource` messages
reflect the effective, interface-specific reservation. That initial log is
informational only and was left unchanged to avoid a framework edit.

This does not change channel selection, monitor-mode commands, `airodump-ng`,
Scapy injection, RF payloads, sudoers, or any BLE Actions. It does not imply
compatibility with all third-party Wi-Fi plugin Actions: their legacy generic
Alfa resource locks remain separate, and should not be used concurrently on
the same physical adapter. Real-hardware frame injection remains unverified.

## Phase 5K — Wi-Fi TX/RX capture diagnostics (2026-11-25)

- The November 25 two-adapter hardware test confirmed both interface-specific
  resource locks and clean Action Stop/Artifact creation, but no Remote ID
  observations were decoded. The supplied ZIP held a previous BLE RX summary,
  not the new Wi-Fi TX/RX summaries, so RF injection was not established.
- Wi-Fi Receive now records raw PCAP frame count, Beacon count, the count of
  Beacons with the synthetic `SIM-FISSURE-RID` SSID, recognized OpenDroneID
  MessagePack count, decoder accepted/rejected count, and PCAP file size in
  `rid_metadata.json` / `rid_summary.txt`. A bounded progress message logs
  these counters approximately every 10 seconds.
- After Airodump-ng has *verified* it has exited, the receiver performs one
  final read of its temporary PCAP before closing the existing decoder. This
  preserves packets buffered until capture close for Artifact evidence.
  Stop still prevents publishing new Detections after an explicit Stop.
- Wi-Fi TX logs the sender READY state and each first/tenth successful Scapy
  `sendp()` attempt. The TX summary includes the helper exit code, monitor
  interface, helper error, and an explicit caveat that successful `sendp()`
  calls do **not** verify actual RF delivery.
- A zero-observation live Wi-Fi capture is described accurately as a live
  capture with no decoded Remote ID observations, not as simulated traffic.
- No monitor-mode commands, sudoers entries, framework code, BLE hardware paths,
  or RF framing have changed. The USB adapter injection/capture combination
  remains to be validated on the physical system.


### Phase 5M: BLE 1M synthetic Location/Vector TX

The independent B210 and HackRF **Transmit** Actions now expose **Transmit
Location/Vector** (default true) and synthetic latitude, longitude, geodetic
altitude, horizontal speed, and heading. Basic ID and Location messages are
broadcast as **separate** 25-byte ASTM F3411/OpenDroneID v2 BLE 4 service-data
advertisements (`0xFFFA`, App Code `0x0D`) sharing the same static test MAC.
Location has no aircraft identifier: the receiver must hear a Basic ID from
that MAC first. Basic ID-only operation is still available by setting
Transmit Location/Vector to false.

The B210 TX interleaves Basic ID and Location within its repeated packet batch.
HackRF 1 Hz periodic TX emits one of each separated by 25 ms in a repeating
cycle. These are fixed position test messages, NOT moving telemetry or live
GPS measurements; all positions are self-reported. The Location timestamp is
explicitly unknown because a static IQ file is repeated. No operator location
or System message is synthesized. Existing native Bluetooth `rid_bluetooth_receive`
uses dump3411 to correlate both messages and produces Target location patches.
The standalone B210/HackRF live RX helpers also decode Location/Vector and
associate it with a recently received Basic ID from the same BLE advertiser.
The first valid position bypasses identity-only throttling; later position
updates are limited to one per second per ID. Unassociated or invalid
positions never create a map marker. Basic ID-only behavior is unchanged.
SDR Location/Vector reception is verified offline; physical RF validation
is pending. The SDR decoder still covers one legacy BLE 1M channel at a time.

CatSniffer v3.1 Catnip VHCI `start_scanning()` currently hardcodes BLE legacy
advertising channel **37 (2402 MHz)**, so match BLE Transmit channel 37 when
using CatSniffer as the receiver. A one-channel sniffer cannot guarantee
coverage across BLE legacy channels 37, 38, and 39, Bluetooth 5 extended
advertising, or Wi-Fi-based Remote ID. Do not use it alone as an exhaustive
operational sensor. A successful `hci1` test establishes software integration,
not completeness of airspace coverage.

**Test:** Keep `catnip vhci start` active; on a separate SDR-equipped node run
B210 Bluetooth LE Transmit with channel 37, ID `SIM-FISSURE-01`, Transmit
Location/Vector=true, position 40.722/-74.020, geodetic altitude 35 m,
speed 4 m/s, heading 90 deg. On the CatSniffer node use Bluetooth Receive
with adapter `hci1`, duration 15 s and Target updates enabled. Confirm
Detections and Target updates with non-null coordinates on the Tactical Map.
The operator verified that changing transmitted coordinates moves the same
Target on the map; the coordinates are self-reported values from the synthetic
RF broadcast, not the physical position of either radio or RF geolocation.
Observe local RF rules and use controlled conducted/shielded testing where
applicable.


## Phase 5N — Dynamic BLE Remote ID flight trajectories (2026-12-01)

The existing **USRP B210 Bluetooth LE Transmit** and **HackRF Bluetooth LE
Transmit** Actions now support automated synthetic flight tracks. No new Action,
receiver backend, CatSniffer hardware type, or FISSURE core changes are required.

`Trajectory Mode` values:

- **static** (default): legacy Phase 5M behavior; uses the unchanged repeating
  IQ file source and existing Frames/Gap or HackRF cycle settings.
- **straight**: latitude/longitude/altitude are the starting position; the
  provided speed and heading define continuous great-circle motion.
- **circle**: latitude/longitude specify the *center*; the aircraft starts north
  of that point, travels clockwise with the provided radius and speed, and
  continuously updates its heading. Altitude stays constant.
- **waypoints**: starting latitude/longitude/altitude are the first point; enter
  destinations as `lat,lon` or `lat,lon,alt` separated by semicolons. The
  aircraft interpolates the great-circle path and altitude between points,
  computes course and vertical speed, and hovers at the last waypoint. It
  does **not** teleport back to the start.

Moving modes require **Transmit Location/Vector=true** and nonzero ground
speed. They emit one Basic ID plus one fresh Location/Vector message per
second on the selected BLE channel, with both frames using the same synthetic
MAC. The exact one-second cadence is paced by SDR *sample count*. The
Location/Vector timestamp remains unknown, rather than reporting fictional
wall-clock time. Position data is always **synthetic/self-reported**, not
RF geolocation.

Moving-mode transmit uses a bounded, Python-backed GNU Radio source that
generates only the two current BLE packets in memory. No flight-duration IQ
file is recorded; its operation Artifact contains a JSON flight plan and a
short track preview, plus the usual TX result summary. The ordinary static
TX IQ Artifact is unchanged. The existing receiver still creates and updates
one Target as its Remote ID Location/Vector packets change.

The B210 **Frames per Repeated Batch** and **Inter-frame Gap**, and the HackRF
**Basic ID + Location Cycle**, apply only to static mode. Moving modes
currently use fixed 1 Hz updates and a 25 ms separation between message
packets, independent of those controls. Duration 0 runs until Stop; other
values end the transmit process at the specified duration. The HackRF's
existing LO-offset/zero-IQ limitations are unchanged.

**Test (authorized conducted/shielded lab):** On the B210 transmitter select
BLE channel 37 (Catnip VHCI's currently monitored channel), Transmit
Location/Vector true, Trajectory Mode `circle`, synthetic center coordinates
40.722/-74.020, altitude 35 m, speed 4 m/s, circle radius 60 m, duration
120 seconds. On the CatSniffer receiver start the unchanged Bluetooth Receive
Action using `hci1`. Expect the existing SIM-FISSURE-01 Target to travel in
a roughly 60 m radius circle, completing one lap in about 94 seconds.

**Hardware validation (operator-reported, 2026-12-01):** The B210 transmit
path successfully delivered Basic ID and Location/Vector messages to the
CatSniffer `hci1` receiver. The existing FISSURE Target appeared on the
Tactical Map, moved when its transmitted coordinates were changed, and
subsequent waypoint-trajectory testing was reported to be working. The
CatSniffer Bluetooth Receive Action was also observed to stop cleanly. This
is not a claim that every trajectory pattern, prolonged uninterrupted dynamic
transmission, UHD underflow behavior, or HackRF moving-mode transmission has
been fully validated on hardware. The automated suite passed 243 tests.

**Receiver/hardware caveats:** CatSniffer VHCI currently monitors BLE channel
37 only; it is not a general multi-channel or BLE 5/Wi-Fi Remote ID sensor.
Stop and hardware-lock cleanup should be verified for each SDR transmit mode.
This is for authorized testing and not a compliant real-drone Remote ID
transmitter or an exhaustive real-world tracking solution.


## Phase 5O — Wi-Fi Beacon Location/Vector and flight trajectories (2026-12-02)

**Wi-Fi Beacon Transmit** now sends a synthetic OpenDroneID v2 **Basic ID plus
Location/Vector** message in **one Wi-Fi Beacon Message Pack by default**.
Wi-Fi Remote ID uses the same OpenDroneID Location/Vector message encoding
as BLE; the 802.11 vendor information element is a different transport. A
Message Pack contains a v2 header (`f2 19 02`) followed by two 25-byte
messages. The transmitter's synthetic MAC and Basic ID remain stable, so the
existing Wi-Fi Receive Action's OpenDroneID C decoder should associate the
updates with one Target on FISSURE's Tactical Map.

The existing **Wi-Fi Beacon Transmit** Action supports the same geometry as BLE:

- **static** (default): selected synthetic position, altitude, speed, and heading.
- **straight**: starts at entered coordinates; moves along entered heading at
  ground speed.
- **circle**: entered coordinates are the circle CENTER; starts north of center
  and moves clockwise using Circle Radius and Ground Speed.
- **waypoints**: semicolon-delimited `lat,lon[,alt]` destinations, starting
  from the Action's initial coordinates. Changes height between points;
  stops and holds at the last waypoint.

At the default 1-second Beacon interval, a newly generated Location/Vector
message is sent in each Beacon. If operators choose a shorter Beacon interval,
positions are recalculated on every Beacon using elapsed monotonic time. This
is a *transmitter timing model*, not verified RF delivery timing. More than one
Beacon per second or unusual interval settings are test options, not a Remote
ID compliance claim.

**Transmit Location/Vector** defaults to `true`. The original Basic-ID-only
behavior remains available by setting it to `false` for decoder regression
checks; moving modes reject that combination. Default synthetic coordinates:
`40.722, -74.020`, geodetic altitude `35 m`, heading `90°`, ground speed
`4 m/s`. Coordinates, velocity and trajectory are **synthetic/self-reported**;
never interpret them as RF-derived geolocation. No System/Operator message is
invented: this test Action does not know the real control-station coordinates
or operator identity. This remains an experimental synthetic test transmitter,
not a complete legal Remote ID compliance implementation.

The Action reuses the existing selected Wi-Fi interface, channel tuning,
monitor-mode session, Scapy `sendp()`, per-interface locks, Stop file and
cleanup. The privileged sender imports only Python standard-library modules,
including shared geometry (`rid_flight_path.py`) and location encoding
(`rid_odid_location.py`); it does **not** require NumPy, GNU Radio, or BLE
hardware software. Those shared modules are also used by BLE without changing
its IQ source, packet coding, or receive path. The Wi-Fi receive/decode/Target
reporting code is **unchanged**.

**Hardware test — two adapters (pending):** Install this complete updated plugin
on the Wi-Fi transmitter Sensor Node and restart FISSURE/Sensor Node to unload
previous modules. Keep a distinct Wi-Fi monitor-mode receiver on the same
channel (6 by default). Run `Wi-Fi Beacon Transmit` with Location enabled and
Trajectory Mode=`circle`, radius 60 m, speed 4 m/s, duration 120 s, interval 1 s.
Start the existing Wi-Fi Beacon Receive Action on the second adapter and inspect
its decoded Remote ID observation Artifact, Detections, and Tactical Map.
Expect one SIM-FISSURE-01 Target to move around the circle. Repeat with a
waypoint route and verify clean Stop, adapter restoration, and both TX/RX
Artifacts. Never conclude over-the-air success from `sendp()` return alone.

**Validation performed offline:** Existing plugin regression tests and new
Wi-Fi Message Pack/PCAP, shared encoder/geometry, sender cadence, waypoint,
Operation argument, and cleanup tests. Actual Wi-Fi hardware transmit and
receive with the new Location/Vector Message Pack still require user testing.
The compiled `rid_odid_decode` is host-specific and remains persistent outside
the ZIP; do not erase or rebuild it as part of an ordinary plugin update.

Reference: OpenDroneID Core C `libopendroneid/wifi.c`, `opendroneid.h`,
`opendroneid.c`; OpenDroneID `transmitter-linux/wifi_beacon.c`.
