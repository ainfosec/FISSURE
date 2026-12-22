============
CRC Analysis
============

CRC Analysis investigates cyclic redundancy checks in collected bit
messages. It provides separate **Calculate & Validate** and **Discover**
workflows for evaluating a known model or exploring candidate models.
It works on exact message bits, not on IQ samples.

.. SCREENSHOT TODO: Calculate & Validate with CRC model parameters,
   collection, coverage choices and observed/calculated outcomes.

Calculate and Validate
======================

Add message samples manually or transfer selected messages from
Comparison. Specify a known or custom CRC model with its width,
polynomial, initial value, final XOR value, and reflection settings.
Specify the CRC field location, the covered portion of the message and
how the observed field is interpreted. These are separate assumptions:
a matching polynomial alone is insufficient to specify a CRC algorithm.

The collection supports message-specific CRC field and coverage options
when a single global assumption is insufficient. Calculate the
expected CRC over the defined coverage and compare it with the observed
field. Review per-message outcomes; a single match can occur by chance,
especially for short CRC widths or a large hypothesis search.

Use the result and export controls to preserve the model and outcome
details when reviewing the evidence. Keep message lengths, exact
coverage and bit order consistent with the chosen hypothesis.

Discovering CRC Candidates
==========================

The **Discover** workflow searches for models that can account for the
provided set of messages. Choose the candidate width or widths (8, 16,
32, or a custom width), field and coverage assumptions. The known-model
search uses CRC model definitions from CRC RevEng when the executable
and catalog are available; extended polynomial search uses the
available search facility for a broader investigation.

Assign samples to **Fit**, **Verify**, or **Ignore** roles. Fit messages
constrain the discovery search. Verify messages are held out from
fitting and used to evaluate whether a candidate generalizes to
additional observations. Use varied, independently obtained messages
and record failures rather than accepting a solution that only matches
the fitting collection.

The candidate table and details display model parameters, coverage,
and Fit/Verify outcomes. Choose a promising candidate and use it in
Calculate & Validate for further evaluation. A solution that matches
the observed set does not prove uniqueness or protocol identity. The
available sample diversity, search settings and width affect the
ability to resolve ambiguous candidates.

.. SCREENSHOT TODO: CRC Discover with Fit/Verify samples, candidate model
   results and selected candidate coverage details.

CRC Analysis Implementation
===========================

``fissure/Dashboard/Slots/TSITabSlots/pd_crc_analysis.py`` handles
message samples, model editing, coverage and CRC field selection,
calculation, discovery worker lifecycle, exports and transfer controls.
``fissure/utils/protocol_crc.py`` implements model parsing, bit-level
calculation, observed CRC interpretation, known-model search, and the
extended RevEng integration. Local calculation and discovery can be
used independently of live radio hardware. CRC RevEng-dependent
capabilities require its executable to be available.
