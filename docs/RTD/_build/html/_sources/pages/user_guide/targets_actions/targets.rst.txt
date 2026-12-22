=================
Targets Workspace
=================

Targets provides a focused view of the framework's entity records.
The Target collection is shared with Tactical; selecting a Target here
establishes the context for subsequent Target-oriented workflows within
Targets & Actions. It can include entities discovered through plugin
Actions, observations promoted from Detections or SOIs, and other supported
Target sources.

.. SCREENSHOT TODO: Targets workspace with a representative selected Target,
   details, notes and associated signal information.

Target Details and Evidence
===========================

Search the Target list and select the relevant record, or choose the
Target in the shared context selector. The **Details** area displays
available identity, classification, protocol, frequency, location and
related Artifact information. These fields depend on the source of the
Target and need not all be present. A Target without a position is still
a valid entity record.

- **Save Notes** submits analyst notes to the Target record.
- **View SOI** opens the related source SOI when an association exists.
- **Copy Target ID** copies the entity's identifier.
- **Download Data** builds a local folder containing Target data and
  associated available evidence.

Refresh requests a current Target snapshot from HIPRFISR. Use the
Tactical workspace for the broader map and operational context. The
Target record represents the available entity information at the time of
the review; it should not be treated as independently verified identity
or location.

Target Geolocation
==================

The Geolocation panel shows available estimates, status, method,
collection context and measurement observations for the selected Target.
Where an applicable supported geolocation Action is available, **Start
Geolocation** requests the geolocation workflow through HIPRFISR; **Stop
Geolocation** stops the active workflow. The currently selected Sensor
Node can be supplied as a preferred node.

For RSSI-based workflows, measurements include observation time, receiving
node, power, gain, receiver position and measurement status. The view can
distinguish a collection made by a moving receiver from one using
multiple nodes and can present geometry and quality information. The
estimated position depends on available observations, receiver geometry,
environmental propagation and calibration. A displayed estimate is not
equivalent to a surveyed ground-truth position.

.. SCREENSHOT TODO: Target Geolocation panel displaying collected
   observations, estimate and geometry diagnostics.

Recommended Actions
===================

Plugins and framework workflows can associate Action recommendations
with a Target. Each recommendation identifies a plugin, Action, reason,
and applicable proposed parameters. The recommendation is not itself an
active Operation.

Select a recommendation and review its reason and parameters. **Stage
Action** opens Single Action and attempts to stage the specified capability
and configuration for the selected node. The node must have a compatible
Action and hardware. Staging prepares a candidate configuration; it does
not start execution. **Remove** removes the selected recommendation
from the Target through HIPRFISR.

.. SCREENSHOT TODO: Recommended Actions table and staged recommendation
   parameters, using an ordinary diagnostic or receive Action as an example.

Target History
==============

The **History** area records available events with time, event type,
source and details. Events can include Action execution outcomes,
entity updates and associated external messages. Select a history entry
for more information. The history is not a complete packet capture or
the entire system log.

Targets Implementation
======================

``fissure/Dashboard/Slots/TargetsTabSlots.py`` implements the Target list,
context selector, detail panels, geolocation view, recommendation
staging and history. It uses shared Target records from Tactical and
HIPRFISR, sends note updates via the Target patch interface, and uses
``fissure/Dashboard/TargetDataController.py`` to build the local evidence
folder. See :doc:`../tactical` and
:doc:`../../architecture/information_model`.
