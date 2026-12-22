==============================
Platforms and Deployment Roles
==============================

Use the ``Python3`` branch of the
`FISSURE repository <https://github.com/ainfosec/FISSURE/tree/Python3>`_
for the framework described in this manual. It uses Python 3 and PyQt5,
with GNU Radio implementations selected for the operating environment.

Operating System Selection
==========================

The installer has platform-specific program lists in ``Installer/OS/``.
The practical starting point for a new workstation is Ubuntu 24.04.
Choose the appropriate configuration for each machine, rather than
selecting one OS because another system in the deployment uses it.

.. list-table::
   :header-rows: 1
   :widths: 35 22 43

   * - Platform
     - Flow graph family
     - Installer notes
   * - Ubuntu 20.04
     - maint-3.8
     - Interactive configuration available; individual modern tools
       and plugin dependencies may not support this environment.
   * - Ubuntu 22.04
     - maint-3.10
     - Interactive and headless installer configurations.
   * - Ubuntu 24.04
     - maint-3.10
     - Interactive and headless; reference host/container configuration
       for Apptainer deployment.
   * - DragonOS Noble
     - maint-3.10
     - SDR-oriented Linux environment with a dedicated installer list.
   * - Kali Linux
     - maint-3.10
     - Dedicated installer list.
   * - Raspberry Pi OS
     - maint-3.10
     - Dedicated installer list; check architecture, dependencies,
       radio connectivity and processing capacity.
   * - KDE neon, Parrot Security and BackBox
     - Depends on OS detection
     - Platform-specific or shared installer configurations;
       treat these as experimental.
   * - Windows 11 with WSL2
     - Depends on Linux guest
     - Run a supported Linux environment and configure access to devices
       and services separately.

The table describes installer and graph-selection paths, not equal
testing coverage across all combinations. Ubuntu 24.04 and Ubuntu 20.04
use different GNU Radio maintenance branches. The utility
``fissure.utils.common.get_fg_library_dir()`` maps detected OS information
to the corresponding library family. Python import compatibility alone
does not guarantee compiled GNU Radio or out-of-tree module compatibility.

The headless dispatcher in ``Installer/installer`` accepts Ubuntu 22.04,
Ubuntu 24.04, DragonOS, Kali, Raspberry Pi OS, Parrot and BackBox labels.
For Ubuntu 20.04 use the interactive installer: its OS program list is
available there, but the headless dispatcher does not currently select it.

Deployment Modes
================

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Mode
     - Intended setup
   * - Full
     - Broad workstation installation using the platform's enabled
       default items. Unchecked software is not installed automatically.
   * - Base
     - Shared dependencies, GNU Radio, database, communications,
       graph compilation and other essential workstation components.
   * - Dashboard
     - Operator client for a hub elsewhere. Install optional local tools
       if they are needed by a particular client workflow.
   * - HIPRFISR
     - Hub with PostgreSQL and supporting server dependencies, including
       deployments with no continuously running Dashboard.
   * - SensorNode
     - Node execution environment with radio/tool dependencies and
       graph compilation selected by the mode list.
   * - Custom
     - Choose a tailored set of installer items.

These modes are selection presets. Specific program availability and
selection depend on the OS program list and the matching required-item
names in ``Installer/Modes/`` (for example, ``sensornode.py``).
Inspect the resulting selection for your planned workflows.

A Dashboard-only deployment still needs connectivity to a HIPRFISR
instance for framework data and node tasking. A full standalone
deployment hosts all three components. A node may have specialized
radio drivers or tools that are not required on the Dashboard.

Resource Planning
=================

A clean Linux installation in a user-owned directory reduces package
and permission conflicts. Provide free disk space for the checkout,
software downloads, builds, containers, logs and experimental data.
Uncompressed IQ recordings can grow quickly with sample rate, sample
size and capture duration. Size storage, CPU, memory, device interfaces
and network links according to the expected workload.

Small computers can perform suitable acquisition and protocol-specific
work, while workstations can provide more resources for visualization,
large files, DSP and concurrent processing. Do not infer supported
sample rates, throughput or simultaneous streams from the existence of
a driver or a plugin.
