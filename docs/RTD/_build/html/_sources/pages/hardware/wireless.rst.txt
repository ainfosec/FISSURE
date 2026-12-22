===================================
Wireless and Specialized Interfaces
===================================

Not every RF capability requires a general-purpose SDR. FISSURE
plugins also use network adapters, Bluetooth interfaces, protocol
decoders and external hardware. Integration depends on the
interface visible to the executing Sensor Node and the specific
Action.

Wi-Fi Adapter Configuration
===========================

Wi-Fi devices use their own registry category under
``Sensor Node.hardware.wifi_adapters``. Entries include a
human-readable ``radio_name``, Linux ``interface`` and
optional notes. The ``defaults.wifi_adapter`` value references
a configured adapter.

The scanner's ``find80211x()`` helper examines wireless interface
information using ``iwconfig``. A listed interface can be
added to the node configuration, or entered manually. Verify the
interface name on the node, not the Dashboard machine.

A monitor-mode workflow requires a compatible adapter, driver and
permissions, in addition to ordinary network support. An adapter
that provides the node's command-and-control network should not
also be assumed to be available for retuning or mode changes.
Separate management and specialized sensing interfaces when
practical.

The **WiFi** plugin is the main example of interface-based
wireless integration. Its Actions cover discovery, observations,
logging and geolocation, including workflows that combine wireless
measurements with the node's GPS updates. Interface-specific
setup and capture utilities are part of the plugin's runtime
requirements. The radio measurements are observations, not by
themselves proof of a device's real-world location or identity.

Bluetooth and Protocol Interfaces
=================================

The Drone Remote ID plugin provides examples of capabilities using
host Bluetooth interfaces, a monitor-mode Wi-Fi interface, and
compatible SDR paths. The availability of a mode is dependent on
its helper utilities, hardware, driver and OS.

Other plugin examples use protocol-specific decoders, GNU Radio
implementations and network/file inputs. The included ADS-B,
AIS, RTL433, APRS, HD-Radio and other packages are summarized in
:doc:`../plugins/catalog`. Choose the actual Action appropriate
to the available hardware and input rather than assuming that a
protocol name implies a specific radio.

Some recognized device categories, such as Open Sniffer, can be
represented in hardware configuration without an automatic
discovery implementation. The framework's device labels support
configuration and compatibility checks, whereas the plugin
determines the executable capability.

Software Installation and Testing
=================================

Install the dependencies for the chosen interface on its
execution node. The OS-specific installer lists may include
wireless drivers, specialist software and GNU Radio modules.
Some require additional packages, firmware, helper programs
or host-level privileges.

Confirm the interface is visible and available, that the selected
workflow receives the expected kind of data, and that the
interface returns to its intended state when work stops.
Use authorized test equipment, networks and devices for
experimentation.
