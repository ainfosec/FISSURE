========
Tactical
========

The Tactical workspace provides a shared operational view of Sensor Nodes,
Targets, observations, SOIs, Artifacts, and alerts. It combines a map with
node-specific and ecosystem-wide controls for monitoring state, examining
context, and invoking configured plugin Actions.

Tactical contains three main areas: **Node**, **Targets**, and **Ecosystem**.
These share a Tactical Map while providing different record selections and
execution contexts.

.. SCREENSHOT TODO: Full Tactical workspace showing the map, selected Node
   or Ecosystem panel, and a representative set of non-sensitive markers.

Tactical Map
============

The Tactical Map presents map tiles and overlays for Sensor Nodes,
Targets, Detections, SOIs, and Alerts when valid location information is
available. Markers can be selected to open or highlight associated details.
For nearby overlapping markers, the map can provide a selection menu so the
operator can choose the desired record.

Map Packs
---------

Map packs contain locally available tiles and a manifest describing their
coverage and zoom levels. They are stored in ``map_data/`` on the Dashboard
computer. A demonstration map pack is included in the repository.

- Choose an available map pack from the selector.
- **Refresh** reloads the list of available packs.
- **Download** opens the map pack creation dialog. Provide a name,
  geographic bounds, and desired zoom levels. The dialog can estimate the
  number of tiles before downloading an OpenStreetMap pack.
- **Delete** removes the selected local pack after confirmation.

The map uses available local tile data for its selected pack, allowing
the Dashboard to display a prepared map without repeatedly fetching
its background tiles. Map coverage and zoom depend on the pack contents.
Downloading a new pack requires network access to the tile source.

The map can be panned using its graphics view and zoomed through the supported
zoom levels using the mouse wheel or zoom slider. Changing map packs preserves
and replots applicable overlays from the current Tactical records.

**Detection Labels** and **Target Labels** control the labels drawn with
those marker types. **Show CE Rings** controls the display of available
Target circular-error/uncertainty rings.

Not every record has valid coordinates. The presence of a Detection or
other record in a table does not necessarily mean that a map pin is available.

.. SCREENSHOT TODO: Download Map Pack dialog showing geographic bounds,
   zoom-level selection, and tile estimate.

Node
====

The Node area provides information and controls for a single Tactical node.
Select a Sensor Node marker on the map or double-click a node in the
Ecosystem roster to view its details.

The node card displays its callsign, UUID, and status. The node can be made
the Dashboard-selected Sensor Node by using the card's selection control
when the node is connected. Simply viewing the node's Tactical details
does not immediately change the Dashboard-selected Sensor Node.

This area includes node-specific plugin controls, along with Detections,
SOIs, Targets, and Artifacts.

Single-Node Actions
-------------------

To access a configured Action on the currently viewed Tactical node:

1. **Query** requests the node's available plugins.
2. Choose a plugin and click **Select** to retrieve its Actions.
3. Choose an Action and click **Customize** to retrieve its parameter schema.
4. Review the generated parameter controls and enter applicable values.
5. **Start** sends the Action request to that node.

The widgets are generated from the returned schema and can include text
fields, choices, integer/floating-point inputs, and boolean controls.
Parameters and capabilities depend on the selected plugin, Action, node,
and hardware. An available Action must still be valid for its actual
execution environment.

Each launch carries an Operation ID for lifecycle tracking. The node can
run multiple compatible Operations, and the corresponding status and
results are returned through the framework.

Use **Stop Action...** to control running Operations. See
:ref:`tactical-stopping-actions` below.

Node Media
----------

The Node area provides audio and video receiver shortcuts for the selected
Tactical node. The video shortcut invokes the Base plugin's supported video
streaming Action and launches a receiver using the node's network address.
The audio shortcut opens a local receiver and invokes the corresponding
Base audio streaming Action.

These controls require the relevant streaming dependencies, available
media devices, network connectivity, and compatible Base plugin capability.
They do not imply that the media data travels through the Artifact or
normal command channel.

Node Detections
---------------

The Detections table displays the observations associated with the viewed
node. The visible columns summarize frequency (MHz), power, and observation
time. Select a row to inspect the supporting detail fields supplied by the
observation source.

Details can vary by plugin or detector. An observation can carry an identity,
signal characteristics, timestamps, node information, location, or other
detector-specific data. An observation without a valid location can still
appear in the table.

The table supports plotting available locations and removing individual
displayed records through its context controls.

Two explicit actions allow an observation to be incorporated into longer-lived
framework context:

- **Promote to SOI** sends the selected Detection record to HIPRFISR to
  establish signal-investigation context.
- **Promote to Target** sends it to HIPRFISR to establish context about an
  entity of interest.

Promotion is separate from merely viewing a Detection or plotting it on
the map.

.. SCREENSHOT TODO: Tactical Node > Detections with an observation selected
   and its details visible.

Node SOIs
---------

The SOIs table displays signal records associated with the viewed node,
including frequency, status, and time.

Select a record to inspect its signal information and associated evidence.
Depending on the data available, the operator can view Artifact links,
Detection snapshots, classification information, and analysis history.

**Download Evidence** downloads or reuses the associated verified Artifacts,
builds a fresh local SOI evidence folder, and opens that folder. **Promote to Target** initiates the workflow
for creating a Target from the selected SOI, including relevant identity
and context. The underlying SOI investigation remains distinct from the
Target record.

Signal investigation can be continued in the Signal Analysis workspace
(see :doc:`signal_analysis/index`). SOI table/context controls can change
which SOIs are displayed in Tactical.

.. SCREENSHOT TODO: Tactical Node > SOIs with evidence and analysis
   information visible for one SOI.

Node-associated Targets
-----------------------

The Targets subtab presents the available Tactical Targets relative to the
viewed node, including displayed distance, type, and state. The distance
requires valid positions for both the node and the Target. **Refresh Targets**
refreshes the visible Target IDs from the Dashboard's Tactical records; when
the table is empty, it repopulates from all current Tactical Targets.

Selecting a row displays available details. Map context controls can plot
a valid location, and additional details can be opened in the Targets &
Actions workspace.

**Query Actions** uses the selected Target, the viewed Tactical node, and
the selected node plugin to request applicable Target-associated Actions.
It does not itself execute an Action. The subsequent selection and
customization determine the configured capability.

.. SCREENSHOT TODO: Tactical Node > Targets with a Target row and its
   detail panel selected.

Node Artifacts
--------------

The Artifacts table lists available managed outputs attributed to the viewed
node. Select a row to see its name, type, source, time, file manifest, and
other metadata where present.

- **Refresh** requests current Artifact information for the node.
- **Download** opens the existing verified Dashboard cache when available,
  or requests the managed Artifact files through the shared transfer system.
  The completed download can be opened in the local file browser.
- Context controls provide row and display management.

Removing an Artifact row or clearing the Tactical Artifact table changes
the local Tactical display/cache. It does not remove the originating files
or delete the Artifact from the hub's tracker. Refresh can reload known
Artifacts.

See :doc:`../architecture/artifacts` for storage and transfer details.

.. SCREENSHOT TODO: Tactical Node > Artifacts with a multi-file Artifact
   selected and its file information shown.

Targets Overview
================

The main Tactical **Targets** area provides a system-wide view of the entities
known to the Dashboard. It displays ID, type, and update time alongside the
details for a selected record.

- **Refresh Targets** retrieves current Target information from the hub.
- Select or plot a Target with available position information to see its
  map context. A plotted record and its authoritative hub state are
  different objects.
- **Query Actions** uses the selected Target and the node/plugin currently
  chosen in the Node area. The Node controls then expose the returned
  Action choices.
- **Download Data** requests available Target-associated data through the
  Target data controller.
- The Target detail context menu can expose a source SOI relationship and
  supporting information where available.

The **Geolocate** control requests a supported geolocation session for the
selected Target. The hub coordinates eligible node capabilities and
associated observations. While a session is active, the control can become
**Stop Geolocate**. Supported geolocation depends on the Target, installed
plugin Actions, sensor configuration, position availability, and
measurement conditions.

**Search Similar Targets** is an option passed to the geolocation workflow.
When enabled, the Dashboard supplies the relevant visible Target IDs from
its Targets & Actions table rather than silently including every hub record.
The capability must support the associated workflow.

Available location quality information can be displayed on the map, including
CE rings when present. Location estimates are not guaranteed ground truth.

The Tactical context-menu row deletion and clearing controls manage the
displayed Target records; they are not equivalent to a command that removes
the authoritative Target from HIPRFISR.

For entity context, associated history, and recommendations, refer to
:doc:`targets_actions`.

.. SCREENSHOT TODO: Tactical Targets overview showing a selected Target,
   details, and a representative map position or CE ring.

Ecosystem
=========

The Ecosystem area provides a system-wide node roster, multi-node execution
controls, and an alert table. The roster displays each node's callsign,
status, version, and last-seen time.

Use row selection to choose nodes, **Select All** to select the visible
roster, and **Unselect** to clear selection. The refresh-status control
requests status updates for the applicable selected nodes. Double-click
a node to view its details; the roster context menu also provides a
Pan to Node option.

Multi-Node Actions
------------------

The Ecosystem Action controls use the first selected roster row as the
reference node when requesting plugin information, Action lists, or
parameter schemas.

1. Choose the relevant group of nodes.
2. Click **Query**, select the desired plugin, and click **Select**.
3. Choose an Action and use **Customize** to configure its input parameters.
4. Click **Execute** to request execution on the selected nodes.

The reference node's available Actions and schema do not certify that every
selected node has the same hardware, plugins, or resources. Verify the
selected nodes' capability compatibility before execution.

Each selected node remains responsible for its own execution and resource
allocation. Individual results and execution states are associated with
their originating nodes.

.. SCREENSHOT TODO: Tactical Ecosystem with multiple nodes selected,
   configured Action parameters, and the roster visible.

Alerts
------

The Ecosystem alert table summarizes event type, time, and message.
Select an alert to inspect its detail information. Where an alert has a
defined location, it can be plotted or selected on the Tactical Map.
Alert context controls can manage the displayed observations without
requiring the operator to remove underlying SOI or Target context.

.. _tactical-stopping-actions:

Stopping Actions
================

Tactical tracks Operations by node UID and Operation ID so that actions can
be stopped independently rather than treating a node as a single task.

For a single connected node, **Stop Action...** requests a fresh Activity
snapshot. If exactly one verified Operation can be stopped, the control
requests its stop directly. If several are active, the Stop Actions
dialog provides a selection.

For the Ecosystem, **Stop Actions...** opens the dialog for the selected
nodes. The dialog displays Node, Plugin, Action, State, and Operation ID.

- **Refresh** retrieves current Activity snapshots.
- **Stop Selected Actions** requests stops for the selected individual
  Operations.
- **Stop All Actions on Selected Nodes** explicitly requests stopping
  Operations on the chosen nodes; it is not a stop-all command for every
  node in the system.
- **Close** dismisses the dialog.

Operation state can be uncertain when connectivity is lost. The Dashboard
reconciles active Operations with fresh snapshots when connectivity permits.
A stop request does not by itself prove that execution has terminated.

.. SCREENSHOT TODO: Stop Actions dialog showing more than one Operation
   and the individual-stop and stop-all controls.

Tactical Implementation References
===================================

- ``UI/dashboard.ui`` (Tactical workspace controls).
- ``fissure/Dashboard/Slots/TacticalTabSlots.py`` (map selection, node,
  Target, ecosystem, promotion, Action, media, and context menu workflows).
- ``fissure/Dashboard/UI_Components/TacticalMapView.py``
  (local tile rendering and map overlays).
- ``fissure/Dashboard/UI_Components/Qt5.py``: ``DownloadMapPackDialog``.
- ``fissure/Dashboard/Backend.py`` (Tactical command requests).
- ``fissure/callbacks/DashboardCallbacks.py`` and
  ``HiprFisrCallbacks.py`` (node state, record handling, and result forwarding).
- ``fissure/Dashboard/SoiEvidenceController.py``,
  ``TargetDataController.py``, and ``ArtifactTransferController.py``
  (associated data workflows).
- ``fissure/Dashboard/Slots/ActionRecovery.py`` and
  ``fissure/Sensor_Node/SensorNode.py`` (execution lifecycle and recovery).
