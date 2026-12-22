====================
Apptainer Deployment
====================

Apptainer provides a containerized user-space environment for FISSURE.
The installation is split between host preparation and a writable
container sandbox. The host provides device interfaces, udev rules,
drivers, display/audio integration and host-side services such as
Docker-based PostgreSQL and optional TAK Server.

Preparing the Environment
=========================

The primary configuration described by the project is an Ubuntu 24.04
host with an Ubuntu 24.04 container. Other OS and role combinations
should be validated separately.

Clone the Python3 source, then review
``Installer/install_apptainer.sh``. It contains the sandbox path,
host and container OS labels, installation mode, and host-component
flags near the top of the script. The command-line flags enable
components; several are already enabled by default. Change the
configuration values if you intend to omit a default-enabled host step.

For example, after reviewing the defaults:

.. code-block:: bash

   cd FISSURE/Installer
   ./install_apptainer.sh --host-os "Ubuntu 24.04" \
       --apptainer-os "Ubuntu 24.04" --mode base \
       --build-apptainer --install-host-deps --install-fissure-cmd

The available modes match :doc:`platforms`. Run the script with
``--help`` to see device and service options, including UHD,
RTL-SDR, HackRF, Wi-Fi, Meshtastic, Docker/database, IQEngine,
TAK Server and Xpra preparation.

Building and Launching
======================

The build script derives the host FISSURE directory from the
script's location, fills a temporary definition file from
``Installer/fissure_apptainer.def``, and runs the installer inside
a writable Apptainer sandbox. The default sandbox is
``~/fissure_apptainer``; the container-side FISSURE checkout is
``/opt/FISSURE``.

.. warning::

   A build replaces an existing sandbox at its configured path.
   Back up sandbox-only content first. The host repository and
   database also contain important persistent configuration and data.

The installer generates network keys in the host checkout if the
expected four certificate files do not exist. It can install
``fissure-apptainer`` under ``~/.local/bin/`` to enter
the environment.

Before using that launcher, check ``FISSURE_DIR`` and
``FISSURE_MODE`` in the installed script. The launcher template
contains literal default path and mode values, so these can require
manual adjustment to match the actual checkout and chosen role.
Check the sandbox path as well if you changed it during installation.

.. code-block:: bash

   fissure-apptainer

Inside the environment, use the regular FISSURE launcher for the role:

- ``fissure`` for the Dashboard.
- ``fissure-hiprfisr`` for the headless hub.
- ``fissure-sensor-node`` for a Sensor Node.

For hub-containing modes, the launcher checks the host PostgreSQL
container and waits for its readiness. The launcher also prepares
a writable Matplotlib path and binds the host checkout, udev
information and available graphical/audio sockets into the sandbox.
Check access to the actual devices, files and services needed by
the selected Action.

Host and Container Responsibilities
===================================

Kernel interfaces are provided by the host. A successful container
build cannot install a missing host kernel driver or provide access
to a USB device that the host cannot see. Prepare devices and
permissions on the host, then test access from inside the container.

The host checkout is bind-mounted over the container's FISSURE path,
so code and configuration edits to the host checkout can take effect
inside the container. Container-installed software and compiled
dependencies may still need rebuilding or updating if requirements
change.

For a Sensor Node setup that should start after graphical login,
the installer has an ``--auto-launch-sensor-node`` option.
Inspect its generated host launch configuration and device bindings.

Container-specific and host configuration must agree on paths,
database connections, driver versions and privileges. Use the
diagnostic output of both environments if an Action does not start.
