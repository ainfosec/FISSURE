==========
Operations
==========

An Operation is an executable task on a Sensor Node. The framework
maintains an instance for the task, allocates applicable resources,
provides shared callbacks, and manages its start, completion, cancellation
and teardown. An Action may coordinate multiple distinct Operations;
an Operation ID identifies an individual executable instance.

Operation Interface
===================

The runner loads the selected script from the plugin's
``operations/`` directory and resolves the ``OperationMain``
class. The normal base class is
``fissure.utils.plugins.operations.Operation``.

The instance constructor receives the applicable user parameters and
standard services supported by its explicit signature. The runner
filters the input dictionary against the constructor parameter names.
An Operation that uses a particular framework service must declare
the supported parameter and pass it into the base class. Do not assume
that an arbitrary extra keyword is accepted automatically.

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Method
     - Responsibility
   * - ``__init__``
     - Normalize inputs, initialize plugin-specific instance state,
       and initialize the base Operation with required framework services.
   * - ``get_resources``
     - Describe runtime resources required by the Operation.
   * - ``setup``
     - Prepare task-specific dependencies and environment. Return a
       Boolean indicating readiness.
   * - ``run``
     - Execute the task; long-running work responds to the stop flag
       and yields control cooperatively.
   * - ``running``
     - Base lifecycle indication of the task's running state.
   * - ``stop``
     - Task-specific stop behavior, in conjunction with the base
       Operation's stop mechanism.
   * - ``teardown``
     - Release task-specific resources and external process/graph state;
       the base class also manages declared resource release.

The base class wraps lifecycle methods and initializes state such as
``_setup_complete``, ``_running`` and ``_stop``. Follow the current
base class pattern rather than manually maintaining a second set of
lifecycle flags.

Execution on the Sensor Node
============================

The entry point ``run_plugin_operation`` in
``fissure/Sensor_Node/SensorNode.py`` does the following:

#. Resolves and imports the Operation module and identifies the entry class.
#. Obtains resource information and prepares standard user and framework
   input values. It binds the status callback to the particular instance.
#. Constructs the Operation and initializes its execution context.
   If an operation ID has already been supplied in the applicable request,
   the runner assigns that ID to the instance.
#. Calls setup; if successful, registers the Operation with its
   identifier, parameters, declared resources and lifecycle methods.
#. Starts the task, publishes operation-specific lifecycle events, and
   performs a startup handshake.
#. Finalizes the completed task, calls teardown, removes its registry entry
   and publishes the terminal lifecycle outcome.

An incoming ``_fissure_execution_context`` dictionary is stored in
the Operation's ``execution_context``, separately from the normal user
parameters. One example is remote graphical presentation via Xpra.
This transient execution context is not automatically a complete
persistent provenance record.

With the default ``wait=False``, the runner returns after the startup
handshake or immediate task completion. With ``wait=True``, it waits
for the Operation's completion and finalizer. The return value is an
operation identifier when scheduled, or an absent identifier for
applicable launch failures. A scheduled identifier is not confirmation
that the task ultimately completed successfully.

The correct wait behavior depends on the Action's intended workflow.
For example, file-processing Actions can wait when required, whereas
a manually controlled live receiver generally needs to run while the
operator continues interacting with the framework.

Lifecycle and Stop Handling
===========================

.. DIAGRAM TODO: Operation lifecycle with setup, Starting, Running,
   Stopping, Completed/Stopped/Failed and registry cleanup.

The runner publishes per-operation lifecycle state:

- Starting
- Running
- Stopping, when requested
- Completed, Stopped, or Failed as terminal outcomes

Very short tasks can complete before a separate Running event is
visible. Track the operation ID rather than relying on seeing a
particular intermediate UI message. Node-wide Idle/Running state
summarizes concurrent activity; unrelated active Operations must not
prevent the completion of one Operation from being recognized.

A targeted ``stop_plugin_operation`` request addresses one active ID.
The runner shares its stop task across competing stop paths and waits
for the operation/finalizer. It can retain a pre-registration stop
briefly to handle a request that arrives while the Action is still
being prepared. The registered task's finalizer owns terminal teardown
and registry removal. Setup failure has its own cleanup path, so
task-specific setup and teardown should be designed to handle
partially initialized state.

The base stop wrapper sets the stop flag and waits for ``run`` to
exit before executing task-specific stop logic. Consequently a
long-running task must observe ``self._stop``. Do not put the only
mechanism that unblocks a permanently waiting loop into the
task-specific stop method. Use bounded waits, cooperative sleeps,
and the existing ``_sleep_stop_aware`` helper where appropriate.
Drain or handle external process output and terminate processes
reliably on interruption.

Allow exceptions representing actual failures to propagate to the
runner after local cleanup. The base run wrapper re-raises failures
and cancellation while updating its running flag; swallowing failures
can cause an incorrect Completed outcome. If the Action requires a
successful Artifact registration, verify that an identifier was
returned rather than treating all no-exception returns as success.

The explicit node-wide Stop All path also stops an active Autorun
playlist to prevent scheduled rows from starting new work after
current Operations are stopped. It differs from the targeted Stop
used by a single execution panel.

Operation Source Files
======================

- ``fissure/utils/plugins/operations.py``: lifecycle wrapping, base
  methods, callback defaults, execution context helpers and Artifact helpers.
- ``fissure/utils/plugins/operations_gr.py``: GNU Radio Operation
  support where the flow graph is integrated as a top block.
- ``fissure/Sensor_Node/SensorNode.py``: Operation import, instance
  construction, registration, lifecycle/status, wait and stop behavior.
- ``fissure/Sensor_Node/utils/resources.py``: resource allocation.
- ``fissure/Dashboard/Slots/ActionRecovery.py``: Dashboard-side
  reconciliation of tracked manual operations.

See :doc:`framework_results` for the result interfaces and
:doc:`examples` for a minimal hardware-independent example.
