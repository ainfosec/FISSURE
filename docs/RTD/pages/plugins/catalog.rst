=======================
Included Plugin Catalog
=======================

FISSURE includes a collection of reference and protocol-specific plugin
packages. The current ``Plugins/`` directory contains the packages below.
Their functions illustrate how different processing, hardware and software
capabilities can use the same Action and Operation contracts.

Availability of a particular Action depends on the executing node's
installed package, compatible hardware, configuration, software
dependencies and workflow filters. The descriptions identify
implemented capability paths, not a claim of test coverage for every
hardware and OS combination.

Core and Example Packages
=========================

Base
----

Provides a broad collection of common Sensor Node capabilities.
The Action definitions in ``Plugins/Base/actions.py`` expose
multiple workflow groups:

- Time, geographic, environmental, filesystem and other detector
  conditions for automation.
- Structured RF observations through fixed-frequency detection,
  scan detection, hardware-specific spectrum sweeps and beacon
  detection.
- IQ recording, playback, live and file inspection, and IQ basic
  analysis.
- Burst conditioning, batch feature extraction and example model
  classification.
- Geolocation, photo/video capture, media streaming and other node
  integration utilities.

Operations use plugin-specific scripts, compatible GNU Radio graph
implementations or other software tools. A single Base plugin
installation does not guarantee compatibility of every Action with
every hardware configuration. The Signal Analysis User Guide describes
the corresponding operator workflows and data products.

Dummy
-----

The Dummy plugin is a hardware-independent collection of example/test
Actions that exercise the native Alert, Detection, SOI, Target,
Action Recommendation, status, CoT and Artifact paths. It can be used
to examine whether a framework component is receiving and displaying
a representative example without depending on an RF receiver.

Dummy observations and example locations are synthetic test data.
They do not demonstrate actual reception, localization accuracy or
protocol identification. The Action and Operation code provides useful
reference material, but verify its individual implementation against
the current lifecycle and result contracts before reusing it.

Mission-01
----------

Demonstrates composition of an Action catalog by delegating Actions
from other installed plugin packages. It declares Base, WiFi and
Dummy dependencies in its manifest. It registers source Action
behavior, schemas, tags and hardware compatibility through the
framework's delegated-action helper. It demonstrates how capabilities
can be grouped for a particular workflow without duplicating
their Operation code.

RF and Protocol Packages
========================

ADS-B
-----

The ADS-B plugin provides RTL2832U aircraft tracking and structured
aircraft-state logging using dump1090. The tracking Action consumes
decoder observations and publishes aircraft information through the
Detection path. The logger Action maintains recorded observations and
aircraft summaries as a managed Artifact. Aircraft position is
dependent on the messages decoded and reported; missing or stale
position fields must not be interpreted as a current measured
aircraft location.

AIS
---

The AIS plugin supports maritime message analysis, including NMEA
file and UDP reception, IQ decoding, synthetic test data, offline
and conducted loopback, and streaming receive paths for applicable
USRP B210, HackRF and RTL-SDR configurations. Separate SDR
transmission Actions are provided for authorized lab use.

The implementation uses pyais for AIS message handling, and applicable
GNU Radio/AIS signal-processing implementations for SDR workflows.
Decoded observations, vessel information and self-reported positions
can feed the Detection and Target paths; applicable recordings and
reports are managed as Artifacts. Receiver and processing
implementation can differ between GNU Radio maintenance versions.

See the package's
`AIS README <https://github.com/ainfosec/FISSURE/tree/Python3/Plugins/AIS>`_
for software dependencies, receiver compatibility and intended
laboratory validation.

APRS
----

The APRS plugin exposes an RTL-SDR monitor for APRS packet reception.
The Operation uses RTL-SDR acquisition (rtl_fm) and multimon-ng for
AFSK1200 decoding, with plugin-owned parsing and normalization.
It reports packet Detections and can create/update station Targets
from decoded station information, including self-reported positions
when available. Optional recording produces managed evidence for
subsequent review. Reception quality and reported positions are
dependent on the observed messages and receiving environment.

Drone Remote ID
---------------

The Drone Remote ID plugin includes OpenDroneID message handling
for Wi-Fi and Bluetooth LE, observation replay, synthetic test
data, and experimental SDR-based BLE receive and transmit paths
for appropriately equipped laboratory systems.

Wi-Fi Beacon reception uses the applicable monitor-mode capture
and decoder backend. Bluetooth reception uses compatible
OS/controller interfaces and the dump3411 helper where supported;
optional external controllers exposed through a standard host
interface can participate in that path. SDR BLE processing and
synthetic test-data Actions are distinct from the OS-level
Bluetooth receive Action. The plugin can translate Basic ID and
Location/Vector observations into native Detections and applicable
Target updates, and preserves relevant observations in result
Artifacts.

Compatibility varies with OS version, decoder dependencies, receiver,
and supported channels, PHYs and message types. Some paths are
experimental; a controlled reception test is not evidence that
the system receives every legitimate Remote ID transmission.
The package-specific
`Drone Remote ID README <https://github.com/ainfosec/FISSURE/tree/Python3/Plugins/Drone%20Remote%20ID>`_
and current Action definitions describe the supported paths.

HD-Radio
--------

The HD-Radio plugin integrates RTL2832U with the nrsc5 receiver
for discovering HD Radio stations and program information.
Its full scan evaluates the configured US FM broadcast channel
range. Its quick scan uses an RTL power spectral survey to
prioritize channels for scanning. Both share a receiver and
result reporting implementation, producing readable station
summaries and structured observation/diagnostic Artifacts.
A frequency not confirmed by an individual scan is not proof
that no HD Radio signal is present.

RTL433
------

The RTL433 plugin uses rtl_433 and compatible RTL-SDR hardware to
monitor supported device transmissions. Its Operation consumes
decoded JSON output, extracts stable device identity and measurement
context, and publishes structured Detections. Optional managed
logging preserves detailed decoder observations and device
summaries. Device-specific measurement support depends on the
decoder and the received protocol; a decoder label is not
necessarily unique identity.

WiFi
----

The WiFi plugin provides discovery, OUI-filtered discovery,
recording/logging and target-oriented geolocation workflows
for compatible Wi-Fi interfaces. Plugin-owned reusable helper
code manages applicable monitor-mode capture and observation
processing. The discovery and geolocation Operations use existing
Detection, position and Target services where appropriate.

The location results depend on received signal strength and
available receiving positions. Geometry, RF environment, receiver
configuration and the quality of observations affect accuracy.
They are estimates rather than independently verified source
coordinates. See the Tactical and Target Geolocation pages for
the operator-facing views.

X10
---

The X10 package demonstrates a protocol-specific, hardware-aware
packet test Action and Operation-owned selection of the applicable
flow graph. It exposes structured field variation in the Fuzzing
workflow for controlled, authorized tests. Its software
and hardware prerequisites are specific to the package; the
presence of a Library packet definition alone does not provide
its executable implementation.

Other Signal and Media Analysis
===============================

Audio Transcription
-------------------

The Audio Transcription package uses FFmpeg and a locally installed
whisper.cpp executable and model to convert an existing recorded
audio input into timestamped text. This is an offline processing
Action, rather than a live speech receiver. The Operation produces
a readable transcription Artifact with relevant source and analysis
metadata. The installed executable and model must be available on
the node where the Action executes. Transcriptions are model
outputs and should be reviewed before use as factual records.

RadarAnalysis
-------------

RadarAnalysis integrates an offline radar pulse analysis Action
into the Inspection workspace. It consumes the selected evidence
and its Inspection context, analyzes the supported representation,
and returns structured Inspection results through the native
callback. Detailed analytical output and applicable plots can
be registered in a managed Artifact. Properties that cannot be
measured from the selected representation are reported as
unsupported, rather than as false physical observations. The
current Action has local Dashboard Inspection context requirements.

Source and Capability Details
=============================

Each plugin's ``actions.py`` defines its currently exposed Action
names, applicable schemas, tags and hardware requirements.
``plugin.yaml`` describes the packaged capability and version.
Inspect the corresponding Operations and helper code to determine
the actual behavior. Where package-specific READMEs and tests
are available, use them for requirements, limitations and
test procedures.

The current
`plugin source tree <https://github.com/ainfosec/FISSURE/tree/Python3/Plugins>`_
is the source of truth for implementation and compatible paths.
This catalog intentionally identifies capabilities at the package
level, rather than duplicating each evolving Action schema.
