======================
Core Information Model
======================

FISSURE connects its workflows through shared information rather than treating
each tool's output as an isolated result.

.. figure:: /pages/Images/core_information_model.png
   :alt: SOIs and Targets are related to Detections, Artifacts, Findings, Alerts, and Action Recommendations.
   :align: center
   :width: 75%

   Conceptual relationships among operational information types. Ownership and
   persistence differ by type, as described below.

Signals of Interest (SOIs)
==========================

An SOI is the primary record for organizing an RF signal investigation. It can
contain signal identity and classification, frequency, location, analysis
stage, supporting observations, Artifact links, and analysis history.

Multiple Signal Analysis workflows use SOIs as context. For example, a
signal identified during collection can be recorded as an SOI and
subsequently associated with a capture Artifact, inspection Finding, or
classification result.

HIPRFISR maintains the shared SOI records. The ``soiUpdate`` callback combines
new information with the existing record, preserving previously known values
when appropriate. Artifact links, Detection snapshots, and analysis history
can accumulate rather than being replaced on every update.

Runtime SOIs are maintained in the hub's in-memory SOI store, distinct from
the reusable signal reference records of the PostgreSQL Library
(``soi_data``). See :doc:`library_database`.

Targets
=======

A Target represents an entity of operational or cyber interest, such as
a device, emitter, or tracked object. Targets organize identity,
classification, state, RF information, location, recommendations, history,
and related evidence as more is learned or work is performed.

HIPRFISR owns the authoritative runtime Target records. Target updates and
patches can add information without replacing all known context. A Target
may refer to a source SOI, preserving the distinction between SOI investigation
evidence and Artifacts generated through Target-specific work.

Targets are longer-lived operational records than Detections, but this
does not guarantee database-backed persistence of every runtime change.
HIPRFISR initializes its Target store from ``YAML/targets.yaml`` and
maintains runtime updates in its dictionary.

Detections
==========

A Detection is an individual observation, normally produced by a sensor or
plugin Operation. It can contain an identification number, the originating
node and Operation IDs, measurements, classification, observation time,
and location where available.

The Sensor Node normalizes native Detection context and forwards the
observation to HIPRFISR. The hub can apply shared handling, including
supported geolocation ingestion, Dashboard forwarding, and TAK publication.

Detections are transient. They need not be promoted to longer-lived SOIs
or Targets automatically. The Dashboard provides separate promotion
workflows, and plugins can also explicitly issue SOI or Target updates.

An observed object's reported location, an estimated location, and the
observing node's position are different quantities. The native Detection
path may use node position as a fallback when no observation position
was supplied. An explicit unavailable location can suppress that fallback,
allowing the observation to appear in the Dashboard without an invented map
position.

Artifacts
=========

An Artifact is a managed output of a workflow or Operation. It can represent
one or more files, together with descriptive metadata, source node, Operation
identity, relationships, and file-level integrity information.

An Artifact can be associated with an SOI, Target, or another relevant record.
The manifest identifies its files rather than carrying their bytes. Files can
remain on their originating node until requested. The framework tracks
metadata separately from transferring file content.

See :doc:`artifacts` for managed storage and transfer architecture.

Inspection Results and Findings
===============================

Inspection results are structured analytical outputs. An Operation can return
an Inspection result through the existing callback path. The Dashboard also
provides tools for examining local IQ data and measuring features.

A Finding is an editable analytical record in the Dashboard's Inspection
workflow. It can hold a title, description, measurement values, data
source, Artifact and file references, and a selected measurement context.
A Finding can be saved into the associated SOI's analysis history.
Findings do not presently constitute a separate hub-wide persistent store.

Alerts and Action Recommendations
=================================

An Alert communicates an event or message that may require operator attention.

An Action Recommendation associates a suggested follow-on Action with a
Target. Showing a recommendation does not itself execute the recommended
Action. Both use existing framework paths instead of requiring plugins
to create independent message channels.

Sensor Node State
=================

Node state describes the Sensor Node itself, not an observed RF signal or
Target. It contains node identity, connection and runtime status, position
information, and other node properties.

The node reports its information; HIPRFISR owns the normalized system-wide
registry record and distributes public state to the Dashboard.

Position and Geolocation
========================

FISSURE distinguishes the Sensor Node's own position from the measured,
reported, or estimated position of an entity of interest.

The Sensor Node maintains position information and reports its availability
and status. Its GPS manager supports configured sources including gpsd,
Meshtastic, saved coordinates, and an internet-based position source.
A plugin Operation that needs its node's position can request a current
snapshot through the existing position callback rather than independently
opening a GPS device.

Some protocols report an entity's own position. For example, a supported
aircraft-position or Remote ID decoder can use coordinates carried by the
received message rather than treating the observing node as the entity's
location. Other workflows estimate a Target's location from observations.

HIPRFISR coordinates supported Target geolocation sessions and collects
associated observations. The current estimation utilities include
received-power-based distance estimation, aggregation of measurements by
position, weighted multilateration, geometry checks, position smoothing,
and uncertainty estimation. The resulting location and available quality
information are associated with the Target for presentation.

The quality and availability of an estimate depend on the signal,
measurement method, propagation conditions, and observation geometry. A
reported or estimated location should not be mistaken for a verified ground
truth position. Not every plugin or Target supports geolocation.

Record Relationships
====================

The following is an illustrative lifecycle, rather than a mandatory sequence
for every workflow::

    Detection
       -> optional promotion to SOI or Target

    SOI
       -> links to Artifacts
       -> Detection snapshots and analysis history
       -> optional relationship to Target

    Target
       -> source SOI relationship (when applicable)
       -> Target-specific Artifacts and history
       -> identity, location, and other updates
       -> Action Recommendations

A workflow can register an Artifact independently and associate it with a
relevant record as appropriate.

Ownership and Persistence Summary
=================================

.. list-table::
   :header-rows: 1
   :widths: 25 37 38

   * - Information
     - Primary owner
     - Current scope
   * - Sensor Node state
     - Node / normalized registry at HIPRFISR
     - Runtime observations and connection state
   * - Detection
     - Producing node; routed by HIPRFISR
     - Transient observation
   * - SOI
     - HIPRFISR
     - Cumulative runtime signal investigation
   * - Target
     - HIPRFISR
     - Cumulative runtime entity context
   * - Artifact
     - Node ArtifactManager; hub ArtifactTracker
     - Persisted manifests and managed files
   * - Finding
     - Dashboard; optionally SOI analysis history
     - Editable analytical result
   * - Alert
     - Producing workflow and framework event path
     - Notification
   * - Action Recommendation
     - HIPRFISR Target record
     - Suggested follow-on Action

Information Model Source Files
==============================

- ``fissure/Sensor_Node/SensorNode.py``: ``send_detection``,
  ``send_soi_update``, ``send_target_patch``, ``send_recommendation``,
  ``send_inspection``, and position/status callbacks.
- ``fissure/callbacks/HiprFisrCallbacks.py``: ``detectionReturn``,
  ``soiUpdate``, ``targetPatch``, ``targetRecommendation``, and promotion
  callbacks.
- ``fissure/Dashboard/Slots/TSITabSlots/sois.py`` and ``inspection.py``:
  SOI management and Findings.
- ``fissure/Dashboard/Slots/TargetsTabSlots.py`` and ``TacticalTabSlots.py``:
  Target and Tactical workflows.
- ``fissure/utils/artifacts.py``: Artifact schema and storage.
- ``fissure/utils/geo.py``: geolocation estimation utilities.
