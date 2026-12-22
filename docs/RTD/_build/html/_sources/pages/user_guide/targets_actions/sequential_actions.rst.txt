==================
Sequential Actions
==================

Sequential Actions organizes multiple configured plugin Actions into an
ordered, operator-controlled workflow on the selected Sensor Node. It
supports repeatable test and measurement sequences without requiring a
separate plugin for every combination of tasks.

.. SCREENSHOT TODO: Sequential Actions with an ordered test sequence,
   per-step timing and the sequence timeline/status display.

Sequence Configuration
======================

Use **Add Action** to configure a sequence entry from an available plugin
Action and appropriate hardware. Each entry includes its individual
parameters and timing controls, including duration, repeat count and
interval between repeats. Double-click an entry to edit it, duplicate
an existing entry to reuse its settings, or move entries up and down to
change their order. Remove entries that are not part of the workflow.

The table shows configured entries and timing, and the total-duration
display estimates the time represented by those settings. Actual elapsed
time can differ because of startup, early completion, stopping and other
execution behavior. The optional **Advance Early** setting allows
a step that has completed to advance early instead of waiting out its
configured duration. The sequence can also be set to repeat.

Use the optional detector condition area for workflows that must await
a matching Detection before beginning. Detector changes are part of
the sequence configuration rather than independent edits to the
Signal Analysis Detector workspace.

Monitoring an Ordered Run
=========================

The sequence execution view shows progress, current Action and repeat,
with separate sequence and Action activity information. Each repetition
has its own tracked Operation. A configured positive duration can limit
a step; a step without a timed limit relies on its completion behavior.
Intervals between repeats are respected by the sequence controller.

Stopping a sequence cancels advancement and requests stopping of its
owned Operations. A failure or an externally stopped step is not treated
as an ordinary completed timed step. The controller distinguishes an
expected duration stop from other terminal events, so other Operations
running on the same node do not determine sequence progression.

A sequence is coordinated by the Dashboard. For autonomous scheduling
and boot-time configuration on the Sensor Node, use
:doc:`../sensor_nodes/autorun`, which has different timing semantics.
With an associated Target the sequence can record execution history.

Sequential Actions Implementation
=================================

``fissure/Dashboard/Slots/SequentialActionTabSlots.py`` stores the
structured sequence entries, estimates duration, manages the run
controller and optional detector conditions, and tracks individual
operation IDs and terminal outcomes. It can record sequence and
individual Action history against the selected Target. The underlying
Actions still execute through the shared Sensor Node lifecycle.
