=========================
Position Sources and Mesh
=========================

Sensor Nodes can report location independently of the RF
observations their Actions produce. The framework uses node
position as operational context on the Tactical Map and as an
input to compatible direction-finding and geolocation workflows.

Position Sources
================

The node's ``gps`` configuration under
``YAML/Sensor_Node_Config/default.yaml`` controls the position
source, automatic startup, initial position and reporting interval.

.. list-table::
   :header-rows: 1
   :widths: 23 77

   * - Source
     - Purpose
   * - ``saved``
     - Use configured latitude, longitude and altitude for a
       stationary node or controlled test.
   * - ``gpsd``
     - Obtain receiver fixes from the node's gpsd service.
   * - ``Meshtastic``
     - Obtain position from a configured Meshtastic interface.
   * - ``internet``
     - Obtain position via Internet-based geolocation; not a
       measured GNSS receiver fix.

The GPS Manager also contains a separate Meshtastic connection
path for applicable hardware configurations. The source selected
must match how the node can access the device.

For a stationary or lab system, set the saved coordinates to
the intended location. Do not use example coordinates from
the template as if they were the deployed node's actual position.
For a moving node use an appropriate live receiver, monitor fix
availability and confirm that location updates reach the hub.

GPS Receiver Setup
==================

Connect the GPS receiver to the Sensor Node and check the
operating system device name. Install and configure gpsd for
that device as appropriate to the host. FISSURE's gpsd path
expects the service to provide position fixes and an applicable
serial device to be available; the probe helper checks the
localhost gpsd socket on port 2947.

Set ``gps_source`` to ``gpsd`` and review
``gpsd_serial_port``, ``gps_autostart`` and
``gps_update_interval_seconds``. The node GPS Manager maintains
a live gpsd watch and caches position fixes as they arrive.
The reporting interval is not necessarily the receiver's native
fix acquisition rate.

When a receiver loses a fix, inspect the node's reported position,
source and status before relying on its location for correlation.
The code in ``SensorNode.get_current_position_snapshot()``
exposes position context to workflows that need the node's
current or cached position.

.. SCREENSHOT TODO: Node configuration with GPS source, position and
   reporting controls.

Meshtastic Connectivity
=======================

A Meshtastic module can provide a source of GPS data, or a
separate, low-throughput message path between compatible
FISSURE components. These roles are distinct.

For Meshtastic network operation, the node configuration includes
``network_type: Meshtastic``, a serial port and serial baud-rate
setting. The hub's ``meshtastic`` configuration includes the
serial device and an automatic connection option. Set up the
Meshtastic devices and their authorized network using the
device's own configuration tools before connecting FISSURE.

The framework's ``FissureMeshtasticNode`` class uses a
serial interface, message encoding/decoding and callback
handling for supported message types. It is not a transparent
replacement for the entire IP transport. Bulk Artifact transfer,
general graphical-tool streaming and high-rate sample data
require an appropriate IP or other data link.

Avoid assigning gpsd and Meshtastic software to the same serial
device. Verify user permissions (for example group membership
and device access rules), serial connectivity and receipt of
supported framework messages.

Position and RF Evidence
========================

A node position locates the sensor; it does not automatically
locate the source of an RF signal. FISSURE can combine node
coordinates with observations and plugin-produced estimates or
self-reported target coordinates, but the meaning and precision
of those results depend on the originating method.

For analysis and geolocation workflows, inspect the source,
timestamps, measurement context, valid positioning information
and the associated SOI, Target or Detection. See
:doc:`../user_guide/tactical` and the Signal Analysis pages in
:doc:`../operation`.
