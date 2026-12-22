======================
Execution Architecture
======================

FISSURE separates the capability exposed to a user from the executable
implementation and its runtime management. This separation allows the
same framework to coordinate distinct capabilities and hardware configurations.

Plugins, Actions, and Operations
================================

A **plugin** packages related capabilities and their supporting resources.
The plugin manifest and Action definitions describe capabilities available
on a Sensor Node.

An **Action** is a configurable capability provided by a plugin. Actions
provide parameter schemas and metadata, and can dispatch one or more Operations.
An Action may be available through multiple Dashboard workflows depending on
its tags, compatibility, and other selection criteria.

An **Operation** is an executable task implementation. An instance encapsulates
the execution lifecycle for a particular run. It may perform signal processing,
interact with hardware, generate or analyze data, or invoke another software
tool.

The Sensor Node runner assigns and tracks Operation IDs, owns the active
Operation registry, and manages the lifecycle. An Operation instance is not
necessarily synonymous with all work performed by an Action that calls it.

Action Discovery and Dispatch
=============================

The framework follows a request/result pattern for discovering and starting
plugin capabilities:

1. The Dashboard or another supported requester queries a Sensor Node for
   available plugin Actions.
2. The selected Action's schema provides configuration information.
3. The requester submits the selected Action and parameters to the node
   through HIPRFISR, or a local node workflow invokes the Action.
4. The Sensor Node resolves the Action in the installed plugin's
   ``actions.py``, checks applicable execution eligibility, and invokes it.
5. The Action can call ``run_plugin_operation`` with a relative Operation
   script name and parameters. The runner loads the corresponding
   ``OperationMain`` class from the plugin's ``operations/`` directory.

An Action can coordinate several Operations; an Operation can also complete
quickly without a long-running activity. The plugin determines the behavior
of the capability, while the runner provides shared execution services.

Lifecycle and Resources
=======================

The runner loads the Operation class, obtains its declared resources,
constructs the instance, and supplies applicable framework callbacks and
services. Local resource allocation mechanisms can help prevent competing
Operations from using the same exclusive hardware resources.

The normal lifecycle includes initialization, setup, execution, stop handling,
and teardown. The runner publishes per-Operation lifecycle events, including
Starting, Running, Stopping, and terminal outcomes (Completed, Stopped,
or Failed), as applicable. The finalizer owns teardown and removal of the
Operation from the active registry.

An individual Operation may finish while others continue running.
Node-wide status summarizes the active Operations rather than assuming
one Action is the only task on the node. Individual Operation stop requests
are distinct from stopping all Operations on that node.

The runner also passes an in-memory execution context separately from the
normal user parameters (the incoming ``_fissure_execution_context`` field).
This context is scoped to the Operation instance; it is not a complete
persistent provenance system.

Results and Framework Services
==============================

Operation instances can receive callbacks and shared services for:

- Reporting status, Alerts, and native Detections.
- Reporting SOI and Target updates and Action Recommendations.
- Returning structured Inspection results.
- Requesting the Sensor Node's current position snapshot.
- Registering managed outputs through the local ArtifactManager.
- Emitting explicit CoT messages when appropriate.

These mechanisms allow compatible workflows to share their output through
existing framework paths. The relationship between specific outputs and
SOIs, Targets, or Artifacts depends on the capability, not simply the
presence of a callback.

Automation
==========

Actions can provide automation at several levels:

- An Action may coordinate multiple Operations internally.
- Dashboard workflows such as Sequential Actions can initiate successive
  Actions through the framework.
- Sensor Node Autorun can execute a configured playlist locally and manage
  its associated activities without requiring each step to be initiated by
  the Dashboard.

The supported scheduling, detector conditions, and controls differ between
these mechanisms. Refer to the corresponding User Guide workflows for their
configuration and usage.

Local and Remote Execution
==========================

Hardware-facing execution takes place on the selected Sensor Node. A local
node shares the computer with the Dashboard but remains a separate runtime.
A remote node has its own software installation, hardware, paths, and
display environment.

Some Dashboard tools operate on locally available files using processing
utilities instead of dispatching an Action. The local-versus-distributed
boundary should be determined by the specific workflow.

Managed outputs intended for another computer must be requested or moved
through the applicable file-transfer workflow rather than opened using a
path that exists only on the Sensor Node.

Execution Source Files
======================

- ``fissure/utils/plugin.py`` (plugin discovery, metadata, and compatibility).
- ``Plugins/ADS-B/actions.py`` and ``operations/`` (representative
  Action-to-Operation separation).
- ``fissure/Sensor_Node/SensorNode.py``: ``plugin_action``,
  ``run_plugin_operation``, ``stop_plugin_operation``, Operation lifecycle,
  and local Autorun scheduler.
- ``fissure/utils/plugins/operations.py`` and ``operations_gr.py``
  (Operation base and GNU Radio helpers).
- ``fissure/Sensor_Node/utils/resources.py`` (resource allocation).
- ``fissure/Dashboard/Slots/ActionRecovery.py`` (Dashboard lifecycle
  reconciliation).

See :doc:`../plugins` and the repository's
`plugin guidance <https://github.com/ainfosec/FISSURE/blob/Python3/docs/ai/plugins.md>`_
for capability development.
