==================
Dashboard Controls
==================

The Dashboard provides the main interface for connecting to the framework,
selecting and configuring a Sensor Node, and navigating FISSURE's workspaces.

.. SCREENSHOT TODO: Full Dashboard with the top bar, menu bar, workspace tabs,
   and status bar visible (a separate crop of the top and bottom controls is
   useful if the full Dashboard is too small to read).

Dashboard Session
=================

The status bar provides the connection controls for HIPRFISR. Depending on
the configured startup behavior, the Dashboard can start a local session
automatically or prompt for a session.

- **Local** starts a HIPRFISR process on the same computer and connects the
  Dashboard to it.
- **Remote** provides an address and protocol selection. TCP connections
  require the address and heartbeat/message ports of the running HIPRFISR.
  The dialog also supports an IPC connection to a local running server.
- **Connect** attempts to establish the requested session.
- **Disconnect** disconnects the Dashboard from the server.
- **Shut Down** requests server shutdown; this is different from detaching
  the Dashboard from a running server.

The main workspace controls depend on successful session initialization and
retrieval of the Library cache. The status area indicates the connection
state. A connection to HIPRFISR does not by itself indicate that any Sensor
Node is connected.

See :doc:`../installation` for deployment and startup, and
:doc:`../architecture/communications` for the transport architecture.

Top Bar
=======

Three cards above the workspace tabs provide access to Sensor Node controls.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Control
     - Purpose
   * - Launch Local Node
     - Start a separate local Sensor Node process. When running, the
       control becomes Stop Local Node.
   * - Select Sensor Node
     - Open a list of nodes known to HIPRFISR and choose the node to use
       in selected-node-dependent Dashboard workflows.
   * - Selected node card
     - Display the selected node's identity and address and open its
       configuration dialog.

Stopping the local node terminates its process and removes its corresponding
registry entry. It does not shut down HIPRFISR.

Choosing a node from the Tactical map or Ecosystem roster can display its
details without changing the Dashboard-selected Sensor Node. Use the
Tactical Node card's selected-node control to establish that context.

Selecting a Sensor Node
=======================

The **Select Sensor Node** dialog lists nodes reported by the hub, including
nickname, UUID, IP information, assigned ID, last seen time, and connection
status.

1. Click **Refresh** when a connected node is not yet listed or information
   needs updating.
2. Select the desired connected node.
3. Click **Select** to request its current settings.

Once the node returns its settings, the Dashboard establishes the selected
node context and refreshes hardware-dependent controls. A disconnected
node cannot establish a new selected-node context. If a previously selected
node subsequently loses connectivity, its cached settings can remain
available for display; this does not make that node available for execution.

The Dashboard stores the selected node UID, address, and settings. Individual
workspaces may also have their own selected records or execution context.

.. SCREENSHOT TODO: Select a Sensor Node dialog showing a connected node
   and the available identity and connection columns.

Configuring a Sensor Node
=========================

Click the selected node card to open the configuration dialog.

The dialog displays node information, including nickname, location description,
notes, and reported configuration. It provides access to Hardware, Local
Actions, and Remote Actions areas.

Hardware configuration is particularly important because many workflows use
the node's declared hardware configuration to discover suitable capabilities
and populate hardware selection controls.

Hardware Configuration
----------------------

The Hardware area contains a scan-results table and a configured-hardware
table. Hardware rows include hardware type, UID, name, serial number, network
interface, IP address, daughterboard, notes, and category where applicable.

To populate the configuration:

1. Use **Auto Scan** to request supported hardware scans.
2. Inspect the scan results. **Guess** and **Probe** provide device-specific
   identification or additional information where supported.
3. Add applicable results with **Add Selected** or **Add All**, or create
   an entry using **Manual Entry**.
4. Review the configured-hardware rows and edit applicable fields. Specify a
   default SDR and Wi-Fi adapter where applicable.
5. Click **Apply** to send the updated node settings and refresh
   hardware-dependent Dashboard controls.

The configured-hardware table records the hardware available for selection;
adding an entry does not install a driver or establish that a specific
device works with every Action. The configuration serializer currently
organizes SDR and Wi-Fi adapter entries with UIDs and category-specific
defaults.

.. SCREENSHOT TODO: Node configuration dialog with the Hardware tab showing
   scan results and configured SDR/Wi-Fi entries; use non-sensitive IDs.

Node Diagnostics
----------------

Remote Actions provide supported IP-based node-management and diagnostic
controls, including connectivity checks, GPS beacon control, system
information, and network-interface information. The dialog also includes
supported local-management controls.

Availability depends on the selected node and communications configuration.
Some actions change node state or require additional OS permissions.
Use administrative controls only on systems you are authorized to manage.

Menu Bar
========

The menu bar provides global configuration, reference materials, and access
to installed software.

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Menu
     - Purpose
   * - File
     - Load or save configuration, remember configuration, and exit.
   * - View
     - Configure color mode and interface scale factor.
   * - Options
     - Access the application's global settings through All Options.
   * - Standalone
     - Open supplied standalone software and flow graph examples.
   * - Tools
     - Access integrated third-party applications, terminal-based tools,
       receiver utilities, reference information, and web resources.
   * - Lessons
     - Open included educational materials.
   * - Help
     - Access framework help, reference material, and project resources.
   * - TAK
     - Access supported TAK connection, server, and CoT-related workflows.

Menu entries that launch other software depend on the relevant installation,
dependencies, hardware, and operating system. Not all of these entries are
Sensor Node Actions: a menu-launched tool may execute on the Dashboard
computer and have its own software interface.

Workspace Navigation
====================

The six workspace tabs are Tactical, Signal Analysis, Targets & Actions,
Sensor Nodes, Library, and Log. Each exposes its own controls and
uses the shared framework state where appropriate.

Some controls are disabled until the required node, record, file, Action,
or hardware is selected. When a workspace is unavailable, first check the
Dashboard-to-HIPRFISR session and the relevant selected-node state.

Dashboard Implementation References
===================================

- ``UI/FissureDashboard.ui`` (main window and menus).
- ``UI/dashboard.ui`` (Dashboard workspace and top bar definitions).
- ``UI/node_select.ui`` and ``UI/node_configure.ui`` (node dialogs).
- ``fissure/Dashboard/Slots/StatusBarSlots.py`` and
  ``UI_Components/StatusBar.py`` (session controls).
- ``fissure/Dashboard/Slots/TopBarSlots.py``,
  ``NodeSelectSlots.py``, and ``NodeConfigureSlots.py`` (node selection,
  local node process management, and configuration).
- ``fissure/Dashboard/UI_Components/NodeConfigureDialog.py``
  (configured hardware and node information).
- ``fissure/Dashboard/Slots/MenuBarSlots.py`` (menu operations).
- ``fissure/callbacks/DashboardCallbacks.py`` (settings and node-state
  responses).
