======================
Node Plugin Management
======================

The Plugins tab provides inventory and deployment controls for
FISSURE plugin packages. It compares the plugins available at HIPRFISR
(the Hub) with those installed on the selected Sensor Node.
Plugin management is supported for online IP Sensor Nodes.

.. SCREENSHOT TODO: Plugin inventory showing Hub and Node versions,
   setup status, plugin details and an example operation log.

Plugin Inventory
================

Choose a node and select **Refresh**. The combined inventory includes
plugins present on the Hub only, the Node only, or both. Inspect the
manifest information, versions, setup status, description and any
reported dependency or setup information for the selected package.

The inventory derives a state from the independent Hub and Node
inventories:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - State
     - Meaning
   * - Missing on Node
     - Available on the Hub but not installed on the selected node.
   * - Node Only
     - Installed on the node but not present in the Hub inventory.
   * - Update Available
     - Hub and Node manifest version strings differ.
   * - Setup Required
     - The installed plugin reports that its setup needs to run.
   * - Setup Failed
     - The plugin setup did not complete successfully.
   * - Up to Date
     - Matching version and applicable setup-ready state.

Up to Date is a package inventory status; it does not prove that every
Action works with every radio, operating system or dependency version.

Deployment and Setup
====================

**Deploy / Update** transfers an applicable Hub plugin package to the
node or updates the installed version. If a plugin includes setup
requirements, the node can execute the package's setup process; inspect
the status and diagnostics rather than assuming package transfer means
all runtime dependencies are ready.

**Repair Setup** reruns applicable setup for an installed plugin.
**Remove** requests removal of the selected installed package and
may offer supported cleanup if the manifest permits it. Cleanup
is plugin-specific rather than a guarantee that every shared system
dependency is uninstalled.

The operation status area identifies the current plugin management
operation, status, time and available diagnostic messages. Refresh
after an operation to review the current version and setup state.

Only deploy trusted plugins, since their setup and Action
implementations execute software on the node. Keep package version
and dependency information accurate, and stop applicable running
activities before replacing software they depend on.

Plugin Management Implementation
================================

``fissure/Dashboard/Slots/SensorNodesPluginsTabSlots.py`` combines the
Hub and Node inventory snapshots into the displayed inventory and
handles deploy, setup repair, removal and returned results.
The inventory is not stored as one authoritative combined package
list on the Dashboard. Each node and HIPRFISR report their own
available packages. See :doc:`../../plugins` for plugin packaging,
Action definitions and execution.
