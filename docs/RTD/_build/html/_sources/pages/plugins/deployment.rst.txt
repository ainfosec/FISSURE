===========================
Plugin Deployment and Setup
===========================

Plugins execute from the installed plugin directory on the Sensor Node.
When the Hub and the node are different computers, transferring an
Action request alone is not enough to provide the implementation.
The framework supports separate package inventory, package deployment
and external setup operations.

Inventory and Versioning
========================

The manifest reader in ``fissure/utils/plugin.py`` obtains the package
name, manifest name, version, description, setup-hook presence,
cleanup flag, required packages and applicable manifest errors.
HIPRFISR and the selected IP Sensor Node independently report their
installed package directories. The Dashboard combines those inventories
into the Plugins tab.

Keep the version updated when changes need to be distributed. Matching
version strings and Ready setup status indicate package-management
readiness, not comprehensive validation of the implementation. This
is separate from whether a user-facing Action is compatible with a
given radio and selected workflow.

Safe Package Deployment
=======================

Deployment through the Plugins tab requests Hub-to-node package
transfer. The Hub assembles a ZIP, records its size and SHA-256 and
coordinates transfer to the selected destination. The node stages and
validates the package and installs it into its plugin directory.
Package handling includes path validation, safe extraction and
replacement handling with backup/restore on applicable errors.
Symbolic links are not accepted in package creation/extraction.

Package replacement and external setup are distinct stages. The
package replacement helper does not itself install external shared
system dependencies. The framework checks declared plugin dependencies;
a package requiring plugins that are not deployed on the node fails
deployment rather than silently copying their implementations.
The applicable node-side lifecycle checks block package operations
when active or dependent work would conflict.

Plugin management is supported on online IP Sensor Nodes. A node that
does not support this management path cannot be assumed to accept a
package through the ordinary command channel. See
:doc:`../user_guide/sensor_nodes/plugins` for the operator workflow.

Setup Hook Contract
===================

A plugin's ``setup.py`` can be executed with one of three operation
arguments: ``check``, ``install``, or ``cleanup``. The helper
``run_plugin_setup`` runs it as a subprocess on the deploying
computer with the Python interpreter and a bounded wait, captures
output and uses the exit status to report the setup result.

.. list-table::
   :header-rows: 1
   :widths: 23 30 47

   * - Hook
     - Exit code
     - Interpretation
   * - check
     - 0
     - Ready
   * - check
     - 1
     - Setup Required
   * - check
     - Other nonzero
     - Setup Failed
   * - install
     - 0 / nonzero
     - Successful setup / Setup Failed
   * - cleanup
     - 0 / nonzero
     - Successful plugin-owned cleanup / Cleanup Failed

A package without an external setup hook is treated as not needing
external setup by the setup helper. Several packages provide a no-op
setup template, for example ``Plugins/Base/setup.py``.

Prefer a safe no-op setup hook until actual plugin-owned dependencies
and installation requirements have been explicitly reviewed.
Do not silently install packages, change driver/udev settings,
modify global Python environments or provision host services merely
because a plugin uses an external tool.

If setup is required, make the check accurate and non-destructive;
make install idempotent and limit it to the necessary plugin-owned
resources. The **Repair Setup** control provides the framework route
to rerun applicable installation/setup. Record errors clearly so
an operator can distinguish an unready environment from an Action
or algorithm problem.

Removal and Dependency Safety
=============================

Removing a plugin deletes the deployed package through the node's
package-management path. Optional cleanup must be explicitly
enabled by the plugin manifest and supported by its setup hook.
Never remove shared host dependencies merely because one plugin
uses them, since other plugins or applications may depend on them.

The Node callback checks for other deployed packages that declare
the selected plugin in their ``required_plugins`` list and blocks
removal in that case. Confirm the actual package and dependent
workflow before removal.

The relevant code is ``fissure/utils/plugin.py`` for package
creation, staging, validation, deployment and setup;
``fissure/callbacks/HiprFisrCallbacks.py`` and
``fissure/callbacks/SensorNodeCallbacks.py`` for coordinated
deployment; and ``fissure/Dashboard/Slots/SensorNodesPluginsTabSlots.py``
for operator inventory and controls. Deploy only trusted packages:
their code and setup hooks execute on the applicable host.
