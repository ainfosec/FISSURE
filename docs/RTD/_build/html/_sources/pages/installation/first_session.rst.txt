=====================
First FISSURE Session
=====================

This walkthrough establishes a local Dashboard, HIPRFISR and Sensor
Node session on a computer installed for standalone use. It starts
without requiring a radio, giving you an opportunity to check the
framework before adding hardware-specific dependencies.

Launch the Dashboard
====================

Open a terminal as the user who installed FISSURE and run:

.. code-block:: bash

   fissure

The installed command launches the Dashboard from the source tree.
The Dashboard loads its configuration and opens the Qt interface.
Launching from a terminal provides additional diagnostics.

Use the **Local** connection option in the Dashboard status area
if configured startup does not already establish a local session.
The Dashboard starts HIPRFISR and connects via IPC. Wait for the
connection and initial Library cache to load before using the
workspaces.

Click **Launch Local Node** in the top bar. Select the connected node
using **Select Sensor Node** if it is not already selected. The
selected-node card provides identity information and configuration.

.. SCREENSHOT TODO: Dashboard after local HIPRFISR and Local Sensor Node
   connections have been established.

If the node shows example position information, review the node's GPS
settings before treating its coordinates as a real position. The
distributed configuration template includes example hardware and
location values; replace them with your own settings.

Try an Action Without Hardware
==============================

The Dummy plugin contains examples that do not require an SDR.
For a quick execution check, use **Targets & Actions > Single Action**.

1. Select the local Sensor Node as the execution context and choose
   the hardware-independent option in the Single Action workspace.
2. Click **Query Actions**, choose **Dummy**, and select the
   ``dummy_status`` Action.
3. Click **Customize**, review the Action's parameters and launch it.
4. Observe the reported status and execution entry. Open **Sensor Nodes
   > Activity** with the same node selected to inspect node activity.
5. Stop a running instance using its execution controls, or allow it
   to finish and verify that its state reflects completion.

If the package is unavailable, review the node's plugin inventory
and package setup. No RF reception or transmission is involved in
this check. The :doc:`../plugins/catalog` describes additional
software-only and hardware-specific capabilities.

.. SCREENSHOT TODO: Dummy status Action and corresponding running or
   completed entry in Node Activity.

Configure a Radio
=================

Connect your radio or wireless adapter to the machine running the
Sensor Node, and install its drivers and dependencies. Open the
selected-node configuration dialog and inspect **Hardware**.
Use Auto Scan or Manual Entry to define the device, choose an
applicable default, and apply the configuration.

Open **Signal Analysis > Survey**, select the configured hardware
and try an available receive or visualization workflow in a suitable
laboratory environment. Confirm that the intended node, device,
driver and antenna are actually in use.

See :doc:`../hardware/radios` for the scope of radio integrations and
:doc:`../user_guide/dashboard_controls` for operator controls.
For detailed RF data handling, follow the Signal Analysis
chapters in :doc:`../operation`.

End a Session
=============

Stop running Actions and close external tools before stopping the
local Sensor Node or shutting down HIPRFISR. A disconnected Dashboard
is not equivalent to a stopped hub and does not necessarily terminate
remote Operations. Use shutdown controls for a process you intend to
stop, rather than disconnecting it and assuming it has exited.

For a headless hub or remote node launched in a terminal, use
``Ctrl+C`` to end that process when its work has been stopped.
If shutdown is unsuccessful, inspect the specific processes and logs
before terminating them. Avoid indiscriminately killing every Python
process on the system.
