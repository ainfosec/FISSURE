==============================
Installation & Getting Started
==============================

FISSURE is installed from its Python3 source tree. The installer combines
role-specific software requirements, GNU Radio, radio drivers, optional
tools, flow graph compilation, launch commands and configuration.

A single workstation is sufficient for exploring the Dashboard, Library,
sample data and hardware-independent Actions. For distributed RF work,
install and configure the hub and each Sensor Node according to their
roles. Hardware and protocol-specific dependencies belong on the system
that executes the corresponding Action.

.. toctree::
   :maxdepth: 2

   installation/platforms
   installation/native_install
   installation/first_session
   installation/distributed_setup
   installation/apptainer
   installation/windows_wsl
   installation/troubleshooting
