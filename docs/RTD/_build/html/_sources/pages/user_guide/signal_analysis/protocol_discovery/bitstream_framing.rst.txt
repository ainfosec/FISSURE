===================
Bitstream & Framing
===================

Bitstream & Framing investigates how raw bits may be encoded and organized
into messages. It can consume recovered bits directly from Demodulation
or load a local bitstream file.

.. SCREENSHOT TODO: Framing view with overview and detail plots, decoded
   bits, candidate boundaries, repeated messages and an expanded selection.

Decoding and Selecting Boundaries
=================================

Select **Demodulation** to load the recovered bits from the preceding
workspace or choose a local bitstream file. Supported local file handling
includes common bit and text representations, hexadecimal and binary
formats. Review the raw bitstream in the overview and detail plots.

Use **Analyze** with automatic settings or open **Advanced Settings**
to guide decoding. Available options include:

- Encoding: Auto, Raw / NRZ, NRZI, Manchester, Differential Manchester.
- Polarity: Auto, Normal, Inverted.
- Analysis range: Entire Bitstream or Selected Region.
- Framing method: Auto, OOK Bursts, Sync Pattern, Timing Gaps, Fixed Length.
- Applicable synchronization pattern, frame length and other limits.

The algorithm can use timing information carried from Demodulation when
available. Raw file input may not contain those timing observations.
The local framing utility generates candidate boundaries based on the
settings and evidence; automatic framing may also use recognizable
preamble, repeated structure and checksum hypotheses. Such hypotheses
still need independent packet validation.

Reviewing Extracted Messages
============================

Switch between raw and decoded bits, show candidate boundaries and zoom
to a region. The message table provides start/end information, message
length, repetition counts, synchronization evidence and a hex preview.
Choose to see all messages, unique messages or repeated messages.
The selected message can be examined and copied in hexadecimal, binary
or ASCII form.

Use **Open Selected** to append selected observations to Packet Analysis,
or **Open All** to transfer the full extracted collection, including
repeated messages. Retaining repeated observations is important when
evaluating consistency across messages. It is not proof that multiple
identical observations are independent transmissions from one entity.

Bitstream & Framing Implementation
==================================

``fissure/Dashboard/Slots/TSITabSlots/pd_bitstream_framing.py`` handles
input, plotting, settings, selected messages, and transfer into Packet
Analysis. ``fissure/utils/protocol_bitstream.py`` handles bitstream
representations and ``fissure/utils/protocol_framing.py`` implements
encoding transformations, candidate extraction, timing gaps, sync
patterns and related framing hypotheses. Analysis uses local arrays and
retains per-message framing and source context where available.
