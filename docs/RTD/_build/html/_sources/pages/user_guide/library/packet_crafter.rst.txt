==============
Packet Crafter
==============

Packet Crafter is a Library-driven message construction tool. It
provides field-level editing for known packet reference layouts
and supports preparing serialized message data for offline tests,
protocol development, or transfer to the Scapy editor for supported
network packet types.

.. SCREENSHOT TODO: Packet Crafter showing an ordinary reference layout,
   field lengths, binary/hex representations, and assembled data.

Creating Test Message Data
==========================

Select a protocol and a packet subtype from the available reference
records. The editor uses the Library's field definitions and defined
lengths to present the message fields. A custom entry can be displayed
when a layout is not available. Field data can be entered in binary
or hexadecimal; use **All Binary**, **All Hex**, and **Restore Defaults**
to change representation or restore the baseline values.

The editor presents both current and reference lengths. Inspect
these before assembling a message, particularly where fields are
not byte-aligned. **Assemble** combines field data into the displayed
hexadecimal message in field order. The assembled hex alone may not
encode the original bit length of a non-byte-aligned packet.

The Packet Crafter includes protocol-specific CRC/checksum calculation
routines for selected known definitions. These are not a general
automatic CRC discovery engine. For investigation of an unknown
integrity check or independently testing a candidate model,
see :doc:`../signal_analysis/protocol_discovery/crc_analysis`.

Message Files and Representations
=================================

The file controls support opening, saving or appending assembled message
data where applicable. Import and Export preserve the packet editor's
field data in YAML, including the protocol, packet type, field names,
representations, and values. The output formatting controls provide
alternative common byte representations for using the assembled data
in other applications.

For supported network packet definitions, **Open in Scapy** transfers a
composed layered packet to the interactive Scapy workspace. The
Scapy-specific controls and ordinary field assembly controls depend on
the selected protocol reference. Creating or exporting packet data is
not the same as transmitting it.

Packet Crafter Implementation
=============================

``fissure/Dashboard/Slots/PacketCrafterTabSlots.py`` handles Library-driven
field selection, format conversion, defaults, assembly, selected
protocol-specific integrity calculations, file import/export and the
Scapy packet-building interface. This editor consumes Library packet
type/field reference data, while Protocol Discovery can additionally
consume independent declarative format definitions and validation rules.
