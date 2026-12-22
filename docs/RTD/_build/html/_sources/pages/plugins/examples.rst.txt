==============================
Developing a Plugin Capability
==============================

This example illustrates the smallest useful hardware-independent
Action-to-Operation path: a timed task that reports status and responds
to Stop. It uses the existing framework rather than introducing a
separate callback system or user interface. It is an instructional
example, not an additional installed plugin included in FISSURE.

Example Action
==============

Create the package directory ``Plugins/Example Plugin/``. The
``plugin.yaml`` example in :doc:`package_structure` describes it.
Place the following interface in the package's ``actions.py``:

.. code-block:: python

   from fissure.Sensor_Node.SensorNode import SensorNode

   PLUGIN_NAME = "Example Plugin"

   ACTION_TAGS = {"example_status": ["All"]}
   ACTION_HARDWARE = {}

   example_status_schema = {
       "params": [
           {
               "name": "duration_s",
               "label": "Duration (s)",
               "type": "number",
               "default": 2.0,
               "min": 0.1,
               "max": 30.0,
               "step": 0.1,
               "decimals": 1,
           }
       ]
   }


   async def example_status(component: SensorNode, parameters: dict,
                            node_uid: str = "") -> None:
       await component.run_plugin_operation(
           component,
           PLUGIN_NAME,
           "example_status.py",
           dict(parameters),
           node_uid,
       )

The function is public, async and defined in the Action module.
Its schema has an exact name match. It has no hardware requirement,
no restricted client/node context, and dispatches the Operation
without redefining its behavior.

Example Operation
=================

Place the implementation in
``Plugins/Example Plugin/operations/example_status.py``:

.. code-block:: python

   import logging

   from fissure.utils.plugins.operations import Operation


   class OperationMain(Operation):

       def __init__(
           self,
           duration_s=2.0,
           node_uid="",
           logger=logging.getLogger(__name__),
           status_callback=None,
       ):
           super().__init__(
               node_uid=node_uid,
               logger=logger,
               status_callback=status_callback,
           )
           self.duration_s = float(duration_s)
           if not 0.1 <= self.duration_s <= 30.0:
               raise ValueError("Duration must be between 0.1 and 30 s.")

       async def run(self):
           await self.status_callback("Processing example")
           completed = await self._sleep_stop_aware(self.duration_s)
           if completed:
               await self.status_callback("Example finished")

The base Operation supplies default setup, stop, resource and teardown
behavior, sufficient for this simple task. The framework injects
the node logger and bound status callback and wraps the lifecycle.
The numeric duration is validated at runtime, in addition to the
UI parameter bounds. The run method returns normally after completion
or when the framework stop flag interrupts its wait. The Operation
does not manipulate the node registry or publish its own terminal state.

The two code snippets are deliberately small: they illustrate the
interface and lifecycle, not a hardware-validated capability.
A more complex task should implement only the additional lifecycle
methods and callbacks it actually needs. Include a safe no-op setup
template when using the standard package setup structure, unless
reviewed external requirements justify additional setup code.

Reviewing the Task in FISSURE
=============================

For an installed example on the selected node, use a general
Single Action workflow: query Actions, select the package and Action,
customize its duration and start it. Inspect the per-operation status
and available Node Activity. Test completion and stopping before
the configured duration. This is a practical way to distinguish
an Action/schema problem from a runtime lifecycle problem without
requiring any SDR.

When extending the example with results, prefer the standard
Operation callbacks and Artifact interface described in
:doc:`framework_results`. When adding hardware, follow existing
metadata, graph resolution and resource conventions in
:doc:`hardware_flowgraphs`.

Existing Examples to Inspect
============================

Choose existing code according to the capability under development.

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Package or file
     - Pattern
   * - ``Plugins/Dummy/actions.py``
     - Simple schema and thin Action dispatch.
   * - ``Plugins/Dummy/operations/dummy_status.py``
     - Hardware-independent status updates and stop-aware timing.
   * - ``Plugins/Base/operations/feature_extraction.py``
     - Processing a batch of IQ inputs and returning feature data.
   * - ``Plugins/Base/operations/iq_basic_analysis.py``
     - Inspection input context and structured results.
   * - ``Plugins/Audio Transcription/operations/transcribe_audio_file.py``
     - External local processing, managed files and human-readable
       output Artifact.
   * - ``Plugins/RTL433/operations/device_monitor_433mhz.py``
     - Live decoder output, Detection callbacks and optional
       managed records.
   * - ``Plugins/WiFi/``
     - Interface-based hardware, reusable helper scripts and
       geolocation integration.
   * - ``Plugins/HD-Radio/``
     - Radio scan results, summaries and supporting unit tests.
   * - ``Plugins/Mission-01/``
     - Delegating existing Actions with package dependencies.

Examples are starting points; inspect the specific code and current
framework contract rather than copying everything in a plugin.
For detailed repository-specific conventions refer to
`AGENTS.md <https://github.com/ainfosec/FISSURE/blob/Python3/AGENTS.md>`_
and
`docs/ai/plugins.md <https://github.com/ainfosec/FISSURE/blob/Python3/docs/ai/plugins.md>`_.

Plugin Validation
=================

Separate several levels of verification.

**Static and controlled tests** verify discoverable function names,
schemas, tags, parameter conversion, packaged paths, and representative
processing and error paths with known input data or controlled mocks.
The repository contains test helpers such as
``fissure/utils/plugins/test_operation.py``, and some plugins have
specific tests under their package directories.

**Framework integration tests** exercise the actual intended workflow:
query, customize, launch, runtime status, result delivery and stop. Use
the correct node context and verify the operation ID, resource
allocation, result identity and Artifact download when applicable.
Test both immediate completion and long-running interrupted execution
without interfering with unrelated Operations.

**Hardware and environment tests** use the real supported radio or
interface, dependencies and operating-system versions in an authorized
laboratory environment. Verify end-to-end data delivery and cleanup,
not merely that a flow graph started or that an external process
did not report an error. Test applicable local and remote configurations.

Report the validation actually performed, and state which combinations
were not evaluated. The examples and test fixtures are not evidence of
hardware operation unless the actual hardware path was exercised.
