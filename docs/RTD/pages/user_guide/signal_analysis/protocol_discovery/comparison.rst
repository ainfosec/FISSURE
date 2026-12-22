==========
Comparison
==========

Comparison is an interactive message editor and collection comparison
tool. It helps investigate similarities, differences, repeated patterns
and possible field boundaries without implying that a visual match
identifies a protocol.

.. SCREENSHOT TODO: Comparison editor, collection of related messages,
   aligned comparison rows and an applicable field layout.

Editing Message Data
====================

The editor offers synchronized binary, hexadecimal and ASCII
representations of message data. Preserve the exact binary length when
comparing messages that are not a multiple of eight bits. Copy
representations or apply the provided transformations as appropriate:
bit inversion, differential encoding/decoding, and Manchester
encoding/decoding. Transformations change the representation; ensure
they reflect a justified encoding hypothesis rather than accidentally
altering the evidence.

Add a message to the comparison collection, or update the selected
collection entry from the editor. The collection may also be populated
from Packet Analysis, retaining supplied message context. Remove
irrelevant entries or clear the collection as needed.

Comparing Multiple Messages
===========================

Select at least two collection entries and choose **Compare Selected**.
The comparison groups the data by bits, nibbles or bytes and supports
left or right alignment. Use grouping that matches the question under
investigation. Different message lengths and alignment choices can affect
apparent invariant or variable positions.

Apply an available Library protocol/packet field layout to interpret
the displayed positions. A field layout provides names and widths for
specified parts of the message, but the analyst must establish that it
is the correct format. The visual comparison is not a validation check.

Select messages and use the CRC transfer control to continue in
:doc:`crc_analysis`, preserving bit-exact observations for calculation
and validation.

Comparison Implementation
=========================

``fissure/Dashboard/Slots/TSITabSlots/pd_comparison.py`` maintains editor
representations, collection entries, transforms, comparison rendering,
alignment, Library field layout selection, and CRC transfers. It operates
on message data in the Dashboard. The selected representation affects
display and editing, not the underlying physical RF samples.
