=============
Single Action
=============

Single Action provides direct operator control of a configurable plugin
Action running on a selected Sensor Node. It is a common execution
interface for capabilities whose purpose and parameters are defined by
the installed plugin, rather than a fixed collection of hardware-specific
controls in the Dashboard.

.. SCREENSHOT TODO: Single Action with compatible hardware, selected
   plugin/Action, dynamic parameters, and execution result.

Action Preparation
==================

Select an online node and appropriate hardware or the hardware-independent
choice for the desired capability. **Query Actions** discovers available
Actions from the node. The selected hardware and Action metadata determine
the compatible choices. Select the plugin and Action, and use **Customize**
to request the parameter schema.

Review the generated controls and the requested configuration. A Target
may be selected in the shared context selector when the Action belongs to
an investigation. A Target recommendation can also stage a configuration
in this panel; review it before starting. Target context alone does not
automatically modify every Action's parameters.

Single Action Results
=====================

The main Action can run directly or be associated with optional detector
conditions. Detector entries are independent configured detector Actions;
they can be used to start a controlled measurement when one of the
configured detectors produces a matching Detection. The Dashboard
recognizes the configured detector's operation and node identity rather
than accepting every unrelated observation as a condition match.
The gate's detector Operations are stopped before the main Action runs.

The execution controls track the requested main Operation, its
status and elapsed duration. Start and Stop refer to this workflow's
owned Operation rather than every Operation on the selected node.
When an Action publishes a managed Artifact, the download control provides
access to the applicable result. If an Action does not publish an
Artifact, the execution summary still records the status and operation
context; a result file is not guaranteed for every Action.

When associated with an existing Target, the workflow records execution
history including the Action, operation identifier, node, status and
duration, with the recorded parameters. Use Target History or Sensor Node
Activity to review the resulting context.

Single Action Implementation
============================

``fissure/Dashboard/Slots/SingleActionTabSlots.py`` manages hardware
compatibility, Action discovery and schema rendering, recommendation
staging, optional detector gating, operation lifecycle, Artifact
acquisition, and Target history. Requests use the framework's node
execution interface. Per-operation lifecycle events determine completion,
so a second independent Operation on the node does not prevent this
workflow from finishing. See
:doc:`../../architecture/execution`.
