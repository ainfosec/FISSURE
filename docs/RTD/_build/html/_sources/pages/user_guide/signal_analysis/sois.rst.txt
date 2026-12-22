====
SOIs
====

The SOIs tab is the primary place to organize an RF investigation. An SOI
represents an RF signal of interest rather than one specific detection or IQ
file. It can collect observations from Sensor Nodes, evidence Artifacts,
measurements, classification candidates, and analyst-entered information.
The Dashboard displays the SOI records maintained by HIPRFISR during the
session.

.. SCREENSHOT TODO: SOIs workspace with an example record selected and the
   Record and Evidence panels populated.

Managing SOI Records
====================

The list displays the SOI name, frequency, and investigation stage. Select a
row to inspect its information. Search and filter the list to locate
records. **Add SOI** creates a record manually;
**Edit** updates its descriptive attributes. The editor accepts a name,
frequency in MHz, bandwidth, modulation, stage, source, analyst classification,
analyst protocol, coordinates, and notes. Populate only the attributes that
are supported by the investigation.

**Refresh** requests the current SOI store from HIPRFISR. **Delete** removes
the selected SOI record from the session after confirmation; it does not
delete linked Artifacts. Separate observations can be inspected without
assuming that they belong to the same emitter merely because their
frequencies are similar.

An SOI can also originate from a promoted Detection or a result of a
conditioning or classification workflow. The underlying observation and
associated evidence remain distinct from the investigation record.

Reading an SOI
==============

The detail area separates different kinds of information:

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - Panel
     - Purpose
   * - Record
     - Descriptive attributes, status, source, location information if
       available, and analyst conclusions.
   * - Evidence
     - Associated Artifacts and their relationships to the SOI.
   * - Detections
     - Observations associated with the signal.
   * - Analysis
     - Findings and analysis results recorded during the investigation.
   * - History
     - Recorded updates and investigation activities.

Evidence links can request an Artifact download and open the downloaded
content. The evidence-folder link can prepare a collected folder of SOI
evidence for review. Consult the metadata and original files rather than
treating a summary as the entire evidence record.

.. SCREENSHOT TODO: SOI evidence and analysis panels showing linked capture
   and a saved finding.

Working from an SOI
===================

Use **Capture** to navigate to the acquisition workflow with the selected
SOI context. **Inspect**, **Classify**, and **Protocol Discovery** provide
navigation to related investigative workspaces; select the applicable
input evidence in the destination workflow. The SOI is not itself a
stream of samples.

Use **Promote to Target** when the investigation identifies an entity that
should be represented as a Target. This is an explicit association between RF
investigation and entity-focused work, not an automatic conversion of every
detection into a Target. See :doc:`../targets_actions`.

SOI Implementation
==================

The Dashboard implementation is in
``fissure/Dashboard/Slots/TSITabSlots/sois.py``. It submits changes through
``signalAnalysisSoiUpdate``, requests snapshots through
``signalAnalysisSoisRefresh``, and uses the shared Tactical promotion
workflow for Targets. SOI identifiers and source node context accompany
record updates. Evidence references are collected from the SOI metadata;
the SOI does not contain the full bytes of its linked Artifacts.
See :doc:`../../architecture/information_model` for record relationships.
