======
Survey
======

Survey provides an interactive view of RF activity using graphical
plugin Actions and supported external SDR applications. It is useful for
discovering signals, examining occupied spectrum, and choosing where to
investigate before initiating a structured detection or acquisition task.

.. SCREENSHOT TODO: Survey with a selected Sensor Node and hardware, Action
   selection, parameters, and available third-party tools.

Running a Survey
================

#. Select an available local or remote IP Sensor Node.
#. Select the relevant hardware and use **Query Actions** to obtain the
   node's available Survey Actions.
#. Choose an Action and select **Customize** to retrieve its parameter
   definition. Set the hardware-specific and Action-specific options.
#. Select **Start** to launch the graphical workflow. Use **Stop** when
   finished.

The Action and hardware choices are dependent on the node's installed plugins
and configured devices. Parameters are rendered from the selected Action's
schema rather than being a fixed set of radio parameters. The exact graph
and controls depend on the chosen implementation.

Survey tracks the actual operation on the executing node. The execution
area displays its status and operation identifier while active. The last
result summarizes the completed operation, including status, Action, node,
operation ID, and elapsed duration. It is an execution summary, not a
structured table of every signal observed in the graphical display.

**Add SOI** opens the manual SOI editor when an analyst identifies an
interesting signal. It uses the same record editor as the SOIs tab.

Local and Remote Graphical Tools
================================

The third-party tools area presents supported applications such as Gqrx,
Universal Radio Hacker (URH), and Spektrum according to the device and
environment. External applications have their own controls and dependencies.

For a local node, supported graphical tools can launch on the local desktop.
For remote IP nodes the Survey implementation supports Xpra-based remote
display presentation for applicable tools and graphical Actions. This
requires functional remote display software and a usable IP connection;
the radio and application execute on the node while the display is
presented to the operator. The Dashboard manages the remote display
lifecycle and prevents conflicting simultaneous Survey/tool presentation
in the same workflow.

.. SCREENSHOT TODO: Running graphical Survey (local or remote) with the
   application window and Survey execution status visible.

Survey Implementation
=====================

``fissure/Dashboard/Slots/TSITabSlots/survey.py`` handles node availability,
hardware compatibility, Action discovery, parameter entry, lifecycle
tracking, and external tool launch. The node executes the selected plugin
Action through the standard operation request; Survey status is associated
with that operation ID rather than an aggregate node status. For remote
graphical presentation the execution request can carry an Xpra display
context. See :doc:`../../architecture/execution`.
