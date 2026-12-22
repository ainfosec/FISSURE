============================
Installation Troubleshooting
============================

Isolate the problem by determining which layer fails: installer,
Dashboard, hub, node communications, hardware discovery, plugin
availability, Operation execution, or result transfer.

Known Conflicts
===============

.. _known-conflicts:

Optional dependencies vary by operating system, GNU Radio
version, device driver, architecture and installed software. The
platform-specific program lists determine which recipes appear and
which are enabled by default. Unchecked items or items whose
recipes are unavailable should not be treated as supported on
every system.

- GNU Radio modules and generated graphs must match the actual
  GNU Radio/Python environment. Recompile the graph category or
  plugin graph with the intended runtime if imports, block
  parameters or bindings differ.
- USB hardware and network-attached SDRs require access to their
  real interfaces, including permissions, firmware and host-level
  driver setup.
- Installing an out-of-tree module, driver or third-party tool does
  not guarantee its compatibility with another installed version.
  Check that the runtime imports and executes the intended build.
- Do not mix installations or use ``sudo`` to work around
  user-path problems. Privileged commands used by supported
  workflows have separate setup requirements.
- External tools can change their packages, build dependencies
  and download locations; consult the particular installer recipe
  and project instructions if the dependency cannot be installed.

Diagnostic Checklist
====================

.. list-table::
   :header-rows: 1
   :widths: 32 68

   * - Symptom
     - What to inspect
   * - Installer item fails
     - The specific command's output and ``Installer/fissure_install.log``;
       confirm OS selection, disk space, network access, clock and
       package dependencies.
   * - FISSURE command not found
     - Launch script installation in ``~/.local/bin`` (native)
       or the container's command path. Start a fresh terminal and
       check the stored checkout location.
   * - Dashboard reports another instance
     - Determine whether the process referenced by
       ``/tmp/fissure.lock`` is still active. Do not run a second
       competing Dashboard or delete an active instance's lock.
   * - Library cache not ready
     - Hub status, PostgreSQL service, database initialization,
       environment values and credentials. A running Docker service
       does not guarantee the database is initialized.
   * - Hub or node will not connect
     - Reachable address, correct channel ports, matching CURVE keys
       and allowed client keys, node launch mode and clock.
   * - Radio not found
     - The executing node's USB or network connectivity,
       device-specific probe, permissions and hardware entries.
   * - Expected Action not displayed
     - Selected node, installed plugins and dependencies, Action tags
       and hardware compatibility, package status and workflow filter.
   * - Action starts but fails
     - Node Activity and logs, actual parameters, selected device,
       operation resources, graph version and tool dependencies.
   * - Artifact cannot be downloaded
     - Artifact metadata and stored file, owner node status,
       destination availability, and Artifact transfer channel.
   * - Remote GUI does not appear
     - SSH reachability and authentication, Xpra installation
       on both computers and the intended execution environment.

Useful non-destructive checks on a native Linux host include:

.. code-block:: bash

   command -v fissure
   python3 --version
   gnuradio-config-info --version
   lsusb
   ip link
   ss -ltn
   docker compose ps

Run the database/Compose check from the FISSURE checkout where relevant.
Some utilities will not be installed in every deployment role.
Use device-specific commands and diagnostics where the generic
checks are insufficient.

Runtime Logs and Reproducibility
================================

The Log workspace displays framework logs and Sensor Nodes > Activity
provides the selected node's operational activity. Start with those
views and the launch terminals. Review the configured logging
filenames and levels in ``YAML/logging.yaml`` and the relevant
framework/node configuration. See :doc:`../user_guide/log` for the
Dashboard log controls.

When reporting a problem, specify the source revision, installer OS
and mode, GNU Radio version, hardware and driver versions, node
local/remote context, plugin and Action, input parameters and the
actual failure output. Distinguish a static validation, a
hardware-independent test and a verified hardware workflow. Remove
private credentials, keys, sensitive addresses and data before
publishing a diagnostic bundle.
