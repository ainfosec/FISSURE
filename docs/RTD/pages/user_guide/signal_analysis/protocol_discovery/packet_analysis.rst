===============
Packet Analysis
===============

Packet Analysis investigates candidate message identity, field meaning,
and supporting or contradictory evidence. It operates on a collection
of bit-exact messages supplied from Bitstream & Framing, a local file,
or pasted message data.

.. SCREENSHOT TODO: Packet Analysis with a collection, candidate
   classification, validation evidence, and decoded field visualization.

Analyzing a Collection
======================

Add messages from the previous framing stage, a file, or pasted hex/binary
data. Each message retains its bit length and source/capture context.
The input table separates message observations and their analysis status.
Select or check the messages of interest and use **Analyze Checked**.

Analysis evaluates candidates independently for each message while
retaining relevant observations about the collection. It can use
versioned packet-format definitions in the Library, reference validators,
or structural layout candidates. Format definitions can specify accepted
lengths, fields, expected constants, ranges and integrity checks.
Only enabled, applicable definitions participate in the format matching
workflow.

Reading Candidate Evidence
==========================

Select an analyzed message to inspect its possible identities and
the evidence for the selected candidate. The result separates observed
facts, candidate checks and candidate fields. Examples of observed facts
include recovered message length, selected encoding, and modulation
information supplied by the previous stage; these are not independent
proof of message identity.

Candidate checks compare expected and observed data, including applicable
format invariants and integrity checks. The UI presents candidate strength,
explanation, and decoded field values with their corresponding bit
ranges. A candidate that matches only a stored field layout or message
length is a structural hypothesis, not a validated identity. Required
checks that fail must remain visible; an unknown or rejected result is a
meaningful analysis outcome.

An applicable independently validated format can support a strong
candidate, while incomplete evidence can support only a possible
candidate. Framing-derived CRC hypotheses do not become independent
verification merely because they passed while finding the frame.
Unframed segments also require particular caution.

Choose messages for additional analysis in :doc:`comparison`. Comparing
similar observations can help identify stable and variable ranges, while
CRC Analysis can evaluate integrity hypotheses separately.

Packet Analysis Implementation
==============================

The Dashboard collection and candidate display are implemented in
``fissure/Dashboard/Slots/TSITabSlots/pd_packet_analysis.py``.
The utility modules ``protocol_packet_analysis.py``,
``protocol_packet_formats.py``, and
``protocol_packet_signatures.py`` beneath ``fissure/utils/`` implement
message parsing, collection analysis, format checks and reference
validation. The packet format schema separates a field layout from the
constraints required to support an identification. See
:doc:`../../../architecture/library_database` for the Library context.
