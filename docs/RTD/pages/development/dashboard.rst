=====================
Dashboard Development
=====================

The Dashboard is a Python/PyQt5 application using Qt Designer UI
definitions, workspace-oriented slot modules, presentation components
and an asynchronous communications backend. It is the operator
interface, not the device execution environment for distributed plugins.

UI Definitions and Layout
=========================

The main design files are located in ``UI/``:

- ``FissureDashboard.ui`` defines the main application window and
  its enclosing controls.
- ``dashboard.ui`` defines the Dashboard workspace screen,
  including workspace widgets, controls and layouts.
- Individual dialog definitions, such as ``node_configure.ui``,
  ``options.ui``, ``detector_selection.ui`` and ``demod.ui``,
  define their respective interfaces.
- ``UI/Icons/`` contains interface imagery.
- ``UI/Style_Sheets/`` contains the light, dark and custom
  stylesheet files.

``fissure/Dashboard/UI_Components/UI_Types.py`` loads Qt
definitions through ``uic.loadUiType()``.
``fissure/Dashboard/Frontend.py`` loads the outer window and
initializes the workspace screen, Dashboard backend, plotting
components and signals. The application uses Qt Designer XML
directly rather than requiring generated Python UI code to be
maintained independently.

Use Qt Designer to modify a layout or inspect widget properties.
The current object names are referenced directly by Python
code, so changing a name requires reviewing its consumers.
When adding new controls, choose descriptive, workspace-specific
names that follow the surrounding interface conventions.

.. SCREENSHOT TODO: Qt Designer showing the Dashboard workspace layout and
   object inspector for a named control.

UI Behavior and Slots
=====================

The frontend's ``connect_slots()`` function connects Qt signals
to behavior in ``fissure/Dashboard/Slots/``. Individual modules
organize behaviors by workspace and functional area.

Examples include:

- ``TacticalTabSlots.py``, ``TargetsTabSlots.py`` and
  ``ListeningPostsTabSlots.py`` for operational context.
- ``TSITabSlots/`` for Signal Analysis, including separate
  survey, capture, conditioning, inspection and protocol-analysis modules.
- ``SingleActionTabSlots.py``, ``SequentialActionTabSlots.py``,
  ``FuzzingTabSlots.py`` and ``PacketCrafterTabSlots.py``
  for operator execution and packet workflows.
- ``SensorNodesTabSlots.py``, ``SensorNodesPluginsTabSlots.py``,
  ``NodeConfigureSlots.py`` and ``TopBarSlots.py``
  for node administration and selection.
- ``LibraryTabSlots.py``, ``LogTabSlots.py`` and
  ``IQDataTabSlots.py`` for their associated workspaces.

The directory/module names are implementation identifiers;
use the current Dashboard controls rather than inferring
their user-facing names from those identifiers.

Keep Qt widget state and rendering in the relevant slot,
controller or UI component. Follow the surrounding imports,
export conventions, Qt/async decorators and function signatures.
For computation that is independent of the interface, a
Qt-independent helper in ``fissure/utils/`` can make testing
and reuse easier.

Local Data and Remote Execution
===============================

Some Dashboard analytical tools process locally available data.
Do not assume every button should dispatch an Operation, or
that every processing routine should execute in the Dashboard.

When work is intended to run on the selected node, use the
existing asynchronous backend and node-specific execution path.
The Dashboard receives responses through callback handlers
and displays the resulting records or status. Do not access
a remote node's file path as though it were on the Dashboard
computer. Use the managed Artifact or appropriate file
navigation/transfer interface.

Observe separate record identities, selected-node state and
operation identities. A selection change, late callback or
unrelated concurrent Action must not update another workflow
by accident. Review how the existing slot correlates its request,
node, response and current execution.

``fissure/Dashboard/Backend.py`` implements the client
communications interface. ``fissure/callbacks/DashboardCallbacks.py``
handles incoming commands and results. Follow the actual
message path and use asynchronous calls to preserve the GUI
event loop. Long-running processing must not block the
Dashboard's response, status updates or Stop controls.

Appearance and Usability
========================

Use the project's Light, Dark and Custom themes and existing
widget/style patterns. Prefer native controls and schema-driven
parameter widgets when they meet the requirement.

- Show units, allowed values and meaningful default choices.
- Avoid adding a second control for an existing capability.
- Provide useful initial, empty, disconnected, busy, success
  and failure states.
- Preserve readability at supported window sizes and scaling.
- Check actual widget names, signal connections and refresh
  behavior after editing Designer files or styles.

Use the current application, not just Designer's static preview,
to verify the layout, theme and control behavior.

.. SCREENSHOT TODO: Representative Dashboard workflow in Light and Dark
   themes to illustrate theme-consistent development.
