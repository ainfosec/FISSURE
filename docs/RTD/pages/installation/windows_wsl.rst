=======================
Windows 11 Through WSL2
=======================

FISSURE can run within Windows Subsystem for Linux 2 using a supported
Linux distribution. The Linux environment runs FISSURE, not a native
Windows port. WSL2 adds separate graphics, networking and peripheral
access considerations.

Set Up the Linux Guest
======================

From PowerShell, follow Microsoft's
`WSL installation instructions <https://learn.microsoft.com/windows/wsl/install>`_.
For a new Ubuntu 24.04 guest, for example:

.. code-block:: powershell

   wsl --list --online
   wsl --install -d Ubuntu-24.04

Complete the requested reboot and initial Linux user setup. Confirm
with ``wsl -l -v`` that the distribution uses WSL2.

Open an Ubuntu terminal and install Git if needed. Clone and install
FISSURE according to :doc:`native_install`. Keep the checkout in the
Linux user's home filesystem. Launch the Dashboard from the Linux
terminal using ``fissure``, and verify that graphical applications
can open. If necessary, refer to Microsoft's
`Linux GUI application documentation <https://learn.microsoft.com/windows/wsl/tutorials/gui-apps>`_.

USB Devices
===========

For USB-connected radios and peripherals, configure device
passthrough from Windows into WSL2. Microsoft's
`USB device instructions <https://learn.microsoft.com/windows/wsl/connect-usb>`_
describe installing usbipd-win and sharing devices with the Linux VM.
For usbipd-win 5.x, after installation and with a WSL terminal open:

- In an administrator PowerShell, use ``usbipd list`` to find
  the device's bus ID and ``usbipd bind --busid BUS_ID`` to share it.
- Use ``usbipd attach --wsl --busid BUS_ID`` to make the shared device
  available to WSL. Replace BUS_ID with the actual identifier.
- In Linux, use ``lsusb`` and the applicable radio-specific driver
  utility to verify access.
- Use ``usbipd detach --busid BUS_ID`` in PowerShell when finished.

USB sharing makes the device available to the guest rather than
to Windows applications while attached. The Linux driver and access
permissions must still work. Recheck attachment after device
reconnection or a WSL restart.

Other WSL Considerations
========================

Verify reachability between the hub, Dashboard, Sensor Nodes and
any external services that need to access the WSL instance. Windows
and WSL network addresses and firewall settings may differ from
a native Linux host, particularly for inbound connections.

A USB peripheral working in Linux does not imply all SDR drivers,
Wi-Fi monitor-mode interfaces, Docker, system services or streaming
tools will work in WSL2. Validate the selected hardware and actual
workflow, and use a native Linux Sensor Node where host integration
needs direct access that WSL cannot provide.

If uninstalling a WSL guest, back up its FISSURE data first.
Unregistering a distribution deletes its Linux filesystem.
