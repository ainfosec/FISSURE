=======
Autorun
=======

Autorun schedules configurable plugin Actions on a Sensor Node. It
supports unattended measurement and other approved activities using a
portable playlist. Unlike an ordered Dashboard-driven sequence,
Autorun runs the configured scheduler on the executing Sensor Node.

.. SCREENSHOT TODO: Autorun workspace with Action configuration, timing,
   detector conditions, playlist rows, and stored playlists.

Building an Autorun Playlist
============================

Select an available node and suitable hardware, then query its available
Actions. Choose a plugin and Action and customize the parameters.
Add the configured entry to the playlist with its timing values.

Each entry defines:

- Plugin, Action and parameter values.
- Delay in seconds before its initial launch.
- Whether to repeat forever.
- Interval in seconds between repeated launches when repetition is enabled.

A delay must not be negative, and an enabled repeating row requires
a positive interval. Remove individual rows or clear the playlist
to revise the configuration. Optional detector entries allow the
playlist to wait for a matching Detection before the schedulers begin.

The entries have independent timing. After a detector gate releases
(if configured), the node schedules each row against its own delay and
repeat interval. This is not a queue that waits for every previous
Action to finish. Independent launches can overlap, subject to
operation eligibility and available resources. Configure timing and
hardware assignments appropriate to the intended workflow.

Playlist Management
===================

The Dashboard can **Import** or **Export** a playlist as YAML. Saving
a playlist to the selected node with **Save to Node** copies the
structured configuration to the node's playlist storage, with
confirmation before overwriting an existing filename. **Query**
retrieves the available playlist names on that node, and **Load**
loads the selected saved playlist into the Dashboard editing workspace.

Start the configured playlist using the Autorun controls. The status
indicates whether the run is waiting for configured detector conditions,
running, stopping or idle. Stop requests cancel the node's playlist
schedulers and stop operations owned by that Autorun run. They do not
instruct the node to stop unrelated Operations.

An optional node startup configuration can launch the node's
``default.yaml`` playlist during boot, after the configured startup-only
Autorun delay. Merely saving a playlist does not by itself enable
boot-time execution. The node must be configured for the requested
startup behavior, with the required plugins and hardware available.

Autorun Implementation
======================

``fissure/Dashboard/Slots/SensorNodesTabSlots.py`` serializes the
playlist, sends query/load/save/start/stop requests, and handles returned
status information. ``fissure/Sensor_Node/SensorNode.py`` validates
playlists, handles boot Autorun, creates independent row scheduler
tasks, manages optional detector gates, tracks run ownership, and
cleans up owned Operations on stop.

For strict ordered runs with per-step completion and duration control,
see :doc:`../targets_actions/sequential_actions`.
