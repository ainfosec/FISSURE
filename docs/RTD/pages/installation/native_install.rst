=========================
Native Linux Installation
=========================

Obtain the Source
=================

Use a normal user account and a directory you own. Install Git through
the operating system's package manager if needed.

.. code-block:: bash

   git clone --branch Python3 https://github.com/ainfosec/FISSURE.git
   cd FISSURE
   ./install

Use the same source revision on the Dashboard, HIPRFISR and Sensor Nodes
when setting up a distributed system. The checkout includes the
installer as well as the Python modules, plugins, UI files,
configuration templates and documentation.

The installer invokes privileged commands where needed. Do not run
the entire installer or application as root on a normal host. Review
the software selection and privileges before starting, particularly on
systems shared with other applications.

Interactive Installer
=====================

The ``install`` shell script identifies the Linux environment,
checks for Qt5, and invokes ``Installer/installer``. If Qt
dependencies are absent, it offers to install them for recognized
platforms.

1. Choose the operating system configuration.
2. Review the categorized program list. Select the appropriate
   installation preset or customize individual items.
3. Include the required role, hardware drivers, GNU Radio components and
   third-party packages for the intended workflows.
4. Review commands and respond to prompts from the installer and
   third-party software.
5. Inspect installation and verification results. Resolve failures
   relevant to your use before proceeding.

.. SCREENSHOT TODO: Installer OS selection window.

.. SCREENSHOT TODO: Installer program selection, presets, and verification
   results with representative categories expanded.

Program entries are defined in OS-specific Python modules. They contain
a display name, shell commands, default selection and category.
Dependencies, drivers, out-of-tree GNU Radio modules and graphs
can be selected separately. The program lists can contain optional
software that depends on additional downloads, supported hardware,
external build systems or user input.

Where a program provides a verification command, the graphical installer
reports its result. This is an installation check, not an end-to-end
test of a radio or plugin. Disk estimates, where provided, are
approximate and can change with dependencies.

Headless Installation
=====================

On supported headless configurations, supply both ``--os`` and
``--mode`` to bypass the installer windows. For example:

.. code-block:: bash

   ./install --os "Ubuntu 24.04" --mode base

For a dedicated hub or remote execution environment:

.. code-block:: bash

   ./install --os "Ubuntu 24.04" --mode HIPRFISR
   # On a separate Sensor Node instead:
   # ./install --os "Ubuntu 24.04" --mode SensorNode

The mode values are ``full``, ``base``, ``Dashboard``,
``HIPRFISR``, ``SensorNode`` and ``custom``. Headless
``custom`` uses ``Installer/Modes/custom.py``; edit its
required-item list before installing.

The headless dispatcher selects and runs commands sequentially.
Individual commands can still need credentials or other input.
A failed command is reported and execution continues, so a final
completion message does not by itself prove that all dependencies
installed successfully.

Installation Effects
====================

The selected items determine which parts of the host are modified.
These may include:

- Python, Qt, GNU Radio, system packages, source builds and
  out-of-tree modules.
- User launch scripts (normally under ``~/.local/bin/``),
  shell environment and desktop entries.
- Privileged-operation configuration using
  ``Installer/password_prompt_exceptions.txt``. Review the commands
  authorized by this item; the Ubuntu 24.04 recipe validates its
  generated sudoers file with ``visudo``.
- Device access rules, driver/kernel configuration, system services
  and group membership.
- FISSURE network certificates in the checkout's
  ``certificates/`` directory.
- External programs and build sources under ``~/Installed_by_FISSURE/``
  and other locations required by individual installers.

The PostgreSQL Database item configures the shared Library database
on hub/workstation installations. The repository Compose file defines
PostgreSQL and pgAdmin services; ``example.env`` supplies a configuration
template and ``db/fissure_db_dump.backup`` seeds the initial database.
The Ubuntu 24.04 installer copies the environment template and restores
the dump after starting the database. Review database credentials and
published ports, use a trusted network, and protect the environment file.
The template values are examples, not production credentials.

Back up active configurations, local data and the database before
re-running an installer item that may replace them. In particular,
regenerating network certificates replaces the certificate directory.
Re-running the PostgreSQL setup is not a general-purpose database
migration procedure.

After Installation
==================

Log out and back in or reboot where group membership, driver or
device-access changes require it. Open a new terminal so launch-command
paths take effect.

Review ``Installer/fissure_install.log`` for dependency errors.
The installer logs the shell and Python output once the main installer
starts. Preserve the relevant failure messages when troubleshooting.

There is no single uninstall command that reverses every installer item.
Before removing a checkout or a container, back up configuration,
database volumes, user plugins and captured data. System packages,
drivers, user groups, services and other installed software must be
reviewed and removed separately if no longer needed.
