=======
Actions
=======

An Action is a named, configurable capability exposed by a plugin.
Action discovery and parameter schemas enable workflows to select and
configure functions dynamically. Actual processing should reside in
Operations and applicable plugin-owned helper code.

Discovery and Configuration
===========================

An Action normally consists of an async function in ``actions.py``,
a corresponding schema variable, and optional metadata mappings.
The loader in ``fissure/utils/plugin.py`` imports the module and
discovers public coroutine functions defined in that module (names
beginning with an underscore and imported coroutine functions from
other modules are excluded). Preserve this boundary; a public async
helper can accidentally become a discoverable Action.

A Dashboard workflow issues a query identifying the selected node,
context and applicable filters. HIPRFISR routes it to that node,
where the available plugins and compatible Actions are evaluated
against the node configuration. Results identify the plugin, Action,
tags and hardware metadata. The **Customize** request retrieves the
selected Action's schema from the executing node.

The node invokes the Action through its normal plugin execution
interface. The Action typically makes a thin call to
``component.run_plugin_operation(...)``. It can also reuse existing
Operations or coordinate multiple Operations where the workflow requires
this.

The capability exposed by the Action and the Operation that implements
its behavior can have the same name, but they are distinct identifiers.
A new Action does not require a new core message or specialized
Dashboard panel simply to expose a parameterized capability.

Action Schema
=============

The schema variable name must match the Action function name followed
by ``_schema``. The loader returns a dictionary containing a
``params`` list; missing or invalid schemas can yield an empty parameter
list. It is important to distinguish an intentionally parameterless
Action from a schema that failed to load.

A typical schema contains a list of dictionaries such as:

.. code-block:: python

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
               "description": "Time spent running the example.",
           },
       ]
   }

Schemas describe parameter presentation, rather than replacing validation
inside the executable implementation. Use parameter names that agree with
the values consumed by the Operation and normalize or validate inputs
as needed, including values received as strings.

The Single Action schema renderer illustrates common control types:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Schema setting
     - UI behavior
   * - ``type: string``
     - Text field when no option list is provided.
   * - ``options``
     - Nonempty list produces a selection combo box.
   * - ``int`` / ``integer``
     - Integer spin box using supplied bounds and step.
   * - ``number`` / ``float`` / ``double``
     - Numeric spin box with bounds, step and supported precision.
   * - ``bool`` / ``boolean``
     - Checkbox.
   * - ``label``
     - Read-only display text for an informational parameter.
   * - ``default``
     - Initial control value.
   * - ``description``
     - Additional explanation, displayed as a tooltip in Single Action.

Specific workflow renderers and integrations can support different
subsets of schema features. Inspect the destination workflow when
introducing a control type. A schema is not an opportunity to expose
every internal algorithm setting: use understandable labels, units,
meaningful choices and sensible defaults. Keep workflow-owned input
paths and correlation IDs out of ordinary editable parameters.

Tags and Workflow Membership
============================

The ``ACTION_TAGS`` mapping associates Action names with tag lists.
Tags allow the framework and operator workflows to discover suitable
capabilities. The workflow's query specifies the required included
tags and optional excluded tags. All requested include tags must
be present; an intersection with the exclude tags prevents a match.

Common tags in the current source include:

.. list-table::
   :header-rows: 1
   :widths: 42 58

   * - Tag or tag group
     - Consumer or purpose
   * - ``sa.survey``
     - Signal Analysis Survey.
   * - ``sa.capture``
     - Signal Analysis Capture.
   * - ``sa.inspection``
     - Signal Analysis Inspection analysis Actions.
   * - ``tsi.detector`` and associated type/mode tags
     - Detector discovery, classification of detection methods
       and detector selection controls.
   * - ``tsi.conditioner`` with source/category/method tags
     - Conditioner input and method compatibility.
   * - ``tsi.feature_extractor`` with profile/source tags
     - Features workflow.
   * - ``tsi.classifier`` with method/source tags
     - Classifier model workflow.
   * - ``iq.record``, ``iq.playback``, ``iq.inspection``
     - IQ capabilities; Archive Replay queries playback Actions.
   * - ``tactical.detection`` and applicable media tags
     - Tactical capability selection and presentation context.
   * - ``fuzzing.data`` and ``ui.fuzzing``
     - Fuzzing workflow selection.

More granular tags appear in ``Plugins/Base/actions.py`` and other
plugins. The exact tag combination expected by the destination workflow
is authoritative; adding a new tag by itself does not implement a
new consumer or change an existing query. Labels such as ``All``
are literal metadata and are not a wildcard for arbitrary required
tag filters.

Reserved Execution Context Tags
===============================

The ``client.*`` and ``node.*`` namespaces have context-filtering
and execution consequences:

- ``client.dashboard`` and ``client.tak`` constrain the requester
  context when present.
- ``node.local`` and ``node.remote`` constrain the node location
  when present.

A missing namespace is permissive, while a present namespace
requires matching a supported context. The runtime checks context
eligibility at Action execution as well as discovery.
Autorun is node-owned and is not restricted by client tags, while
applicable node-location restrictions remain in effect.

Only declare restrictions necessary for the implementation. These
tags describe capability eligibility; they are not a substitute
for authorization, access control, or physical device availability.

Hardware Compatibility and Dispatch
===================================

``ACTION_HARDWARE`` maps an Action to the exact hardware type names
supported by its implementation. Discovery can filter against configured
device types and the requested hardware selection. An Action without
a hardware requirement can be offered for hardware-independent use.
Hardware compatibility does not reserve a device; runtime resources
are described separately in :doc:`hardware_flowgraphs`.

A normal Action receives the executing component, parameters and
node identifier. It performs minimal argument preparation and launches
an Operation with a relative Operation filename, the actual plugin
name and applicable parameters. Preserve any operation ID already
supplied by the workflow when that ID owns the lifecycle, results
and Artifact correlation. The node runner loads the Operation from
the installed package under its ``operations/`` directory.

Delegating Existing Actions
===========================

For a plugin or mission package that exposes an already implemented
Action, use the delegated Action mechanism in
``fissure/utils/plugin.py``. It registers a coroutine wrapper in the
destination namespace and inherits the source Action schema, tags,
hardware compatibility and execution behavior.

``Plugins/Mission-01/actions.py`` demonstrates a mapping from exposed
Action name to source plugin, using ``register_delegated_actions``.
The source plugin remains the owner of the executable implementation.
Missing source packages are skipped by delegation, while a manifest
``required_plugins`` list declares real package dependencies for
deployment. Do not copy the original Action or its schema into a
mission-specific package simply to make it available.
