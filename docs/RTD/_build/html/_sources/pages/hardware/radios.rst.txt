===============================
SDRs and Hardware Configuration
===============================

Radio integration starts with a Linux host or Sensor Node that can
access the physical device. FISSURE configures a reference to the
device and exposes compatible hardware-dependent Actions.

Recognized Radio Families
=========================

``fissure/utils/hardware.py`` defines recognized hardware types,
discovery functions, identifying fields and per-device parameter
helpers. The following table groups the radio types used by
the configuration and Base plugin together.

.. list-table::
   :header-rows: 1
   :widths: 26 29 45

   * - Hardware type
     - Discovery mechanisms
     - Base plugin IQ capability declarations
   * - USRP B2x0 (including B210)
     - UHD device discovery; serial
     - Record, playback, live inspection; also fixed/scan detection
       and selected signal-conditioning Actions.
   * - USRP B20xmini (including B205mini)
     - UHD device discovery; serial
     - Record, playback, live inspection and several
       USRP-based detection/conditioning Actions.
   * - USRP X3x0, X410
     - UHD discovery and probe; device address and applicable
       daughterboard information
     - Record, playback and live inspection.
   * - USRP2, USRP N2xx
     - Network device identification
     - Record, playback and live inspection.
   * - HackRF
     - ``hackrf_info``; serial
     - Record, playback, live inspection and sweep detection.
   * - RTL2832U
     - RTL-SDR utilities; serial
     - Record, live inspection and selected RTL-based detection.
   * - LimeSDR
     - ``LimeUtil --find``
     - Record, playback and live inspection.
   * - bladeRF, bladeRF 2.0
     - ``bladeRF-cli``; serial
     - Record, playback and live inspection.
   * - PlutoSDR
     - Network discovery
     - Record, playback and live inspection.
   * - RSPduo, RSPdx, RSPdx R2
     - USB enumeration
     - Record and live inspection.
   * - CaribouLite
     - SoapySDR device discovery
     - Record, playback and live inspection.

The last column comes from ``ACTION_HARDWARE`` in
``Plugins/Base/actions.py``. It describes the Action discovery
contract, not a guarantee of compiled graph support, functionality
on every OS or measured radio performance. Check the actual Operation
and graph variants for your combination of OS, device and Action.
Protocol-specific plugins define their own supported radio sets.

The hardware type list also includes Computer, 802.11x Adapter and
Open Sniffer; see :doc:`wireless` for non-SDR interfaces. Recognition
or a manually configurable record is not proof of an available
dedicated Operation.

Connecting a Radio
==================

Connect a USB or network radio to the node, supply any applicable
power and install the correct host drivers. For a network SDR,
configure its physical network and host interface, ensure the device
is reachable, and use the vendor device utilities to identify it.

Choose the installer items appropriate to the radio family. Device
firmware, FPGA images and GNU Radio blocks must be compatible with
the software environment. The Ubuntu 24.04 installer includes
dedicated recipes for RTL-SDR, LimeSDR, bladeRF, USRP X300 series,
HackRF/gr-osmosdr and PlutoSDR among its device-specific items.
Availability depends on the selected OS list.

Verify that the executing user can access the device. For example,
UHD discovery tools, ``hackrf_info``, and the corresponding
vendor tools provide a useful check independently of the Dashboard.
Do not infer that a successful USB enumeration proves a radio can
deliver the requested samples.

Node Hardware Registry
======================

Use the Dashboard's selected-node configuration dialog to scan,
edit and apply device records. Details are in
:doc:`../user_guide/dashboard_controls`.

Each node stores its hardware in the ``hardware`` section of
``YAML/Sensor_Node_Config/default.yaml``. SDR records contain
a UID key and fields including:

- ``radio_name`` for the operator-facing name.
- ``type`` for the exact supported hardware type identifier.
- ``serial``, ``ip_address``, ``network_interface``
  and ``daughterboard`` when relevant.
- Optional notes that help distinguish physical devices.
- A ``defaults.sdr`` reference to a configured SDR key.

A small illustrative hardware fragment is shown below. Merge it
into the node configuration and replace the sample identifiers with
your hardware values.

.. code-block:: yaml

   hardware:
     defaults:
       sdr: 0
     sdrs:
       0:
         radio_name: Laboratory SDR
         type: USRP B2x0
         serial: ""
         daughterboard: ""
         ip_address: ""
         network_interface: ""

An empty identifier may allow a driver to use its default device,
but cannot reliably distinguish two matching devices. Use the
verified hardware identity when operating multiple similar radios.

Auto Scan requests device-specific discovery through the selected
node. Guess and Probe allow additional identification on applicable
devices. Manual Entry is useful where a device is not discoverable
by the available scanner. All approaches require checking the
final configured entry and its corresponding physical radio.

.. SCREENSHOT TODO: Hardware scan and configured SDR list, showing a
   default selection and separate identities for multiple devices.

Hardware Selection and Parameters
=================================

Hardware-dependent workflows query Actions using a selected node
and hardware context. The Action's ``ACTION_HARDWARE`` entry
defines compatible framework hardware type names. A type match is
only the first condition for an executable capability.

``get_compatible_sdr()`` prefers a compatible configured default
and otherwise returns the first compatible SDR. Use this helper
only where selecting a default makes sense for the workflow;
explicit operator selection is important in multi-radio work.

``sdr_entry_to_operation_parameters()`` converts the registry
entry to the normalized ``hardware_*`` fields expected by
Operations. These include ``hardware_uuid``,
``hardware_type``, ``hardware_serial``, ``hardware_ip``,
``hardware_interface`` and other identity fields. The USRP
serial-argument helper produces the UHD-style serial selector,
while other radio families may use different addressing.

Hardware gain, antenna, channel and frequency helpers provide
radio-specific configuration information for supported workflows.
The actual legal frequency range, gain, sample-rate limits,
antenna compatibility and driver behavior must be checked for
the selected device and environment.

For plugin authors, see :doc:`../plugins/hardware_flowgraphs`
for flow graph resolution, parameters and resource conventions.
For radio experiments, use suitable antennas or conducted/isolated
test arrangements, and transmit only under applicable authorization.
