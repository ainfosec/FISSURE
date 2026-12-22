=====
Scapy
=====

Scapy provides a graphical environment for composing layered network packets
and inspecting the resulting serialized representation. It integrates
Scapy-based packet construction with the FISSURE execution interface for
authorized network testing on an IP Sensor Node.

.. SCREENSHOT TODO: Scapy layer stack, editable fields, hexdump and Python
   views using an ordinary example packet.

Packet Composition
==================

The source/preset area provides available examples. The layer stack
shows the packet structure; add, remove, reorder and reset layers to
inspect different packet compositions. Select a layer to review its
available fields. Field changes are interpreted using the applicable
Scapy field definitions.

The output area displays the composed packet as a **Hexdump** or
**Python** representation. Copy or save the selected representation
for review. Packet Crafter can also open supported packet definitions
in Scapy.

The available layers, presets and field behavior depend on the installed
Scapy version. Creating a syntactically valid packet does not guarantee
that it is semantically valid for a protocol or test environment.

Sensor Node Interface
=====================

The transmission area shows available interfaces on the selected local
or remote IP Sensor Node. Local interface discovery uses the local
environment; a remote selection requests the remote node's interface
inventory. Unsupported node types and unavailable interfaces disable
the applicable controls.

For authorized lab use, the transmission controls expose interface
selection, sending method, count, interval and a loop option, with
status, operation identifier and available packet-count/rate information.
Transmission runs on the selected node, not implicitly on the Dashboard
computer. Stop requests address the active operation; merely clearing
the packet editor is not a stop request.

Scapy Implementation
====================

``fissure/Dashboard/Slots/ScapyTabSlots.py`` manages presets, the layer
stack, field widgets, serialization, output, interface discovery and
transmission controls. It uses the framework's Scapy compatibility
utilities and the backend transmission request, carrying the serialized
packet and applicable execution parameters to the selected Sensor Node.
The Dashboard can track the transmission through its operation ID and
status messages. Use :doc:`../sensor_nodes/activity` to view node activity.
