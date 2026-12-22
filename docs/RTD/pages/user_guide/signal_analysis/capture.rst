=======
Capture
=======

Capture acquires RF samples as evidence for later investigation. It uses
Capture Actions running on the selected Sensor Node, allowing acquisition
with hardware located either at the operator's computer or remotely.

.. SCREENSHOT TODO: Capture with SOI context, compatible SDR, customized
   acquisition parameters and a completed Last Capture.

Acquiring IQ Evidence
=====================

#. Choose an SOI as context when applicable, or work without an existing
   SOI. Opening Capture from the SOI list can preselect that record.
#. Select an available Sensor Node and radio hardware.
#. Use **Query Actions** to discover available Capture Actions.
#. Select an Action and press **Customize** to retrieve the parameter
   schema. Review the frequency, sample rate, gain, capture duration or
   sample count, and any other fields exposed by that specific Action.
#. Start the capture and monitor the execution status. Use **Stop** when
   an active acquisition must be terminated.

The selected Action determines the actual hardware configuration, output
representation and completion behavior. The Base plugin's IQ recording
Action is an example of an acquisition implementation. Use settings
appropriate to the specific radio and preserve sample format and rate for
subsequent analysis.

Last Capture and Evidence
=========================

When the capture's managed Artifact is available, the **Last Capture**
area shows the resulting evidence. It identifies the Artifact associated
with the acquisition operation rather than treating an arbitrary local file
as the result. The Dashboard tracks the run and Artifact metadata to enable
the following controls as applicable:

- **Download** retrieves the managed evidence for local use.
- **Open Folder** opens the locally available capture content.
- **Inspect** navigates to Inspection with the capture Artifact as context.
- **Link to SOI** explicitly associates the capture Artifact with the
  selected SOI, if it is not already linked.

The last capture can be investigated further in :doc:`inspection`, split
or processed in :doc:`conditioner` or :doc:`iq_data`, and used as input
for later feature or protocol analysis.

Capture Implementation
======================

``fissure/Dashboard/Slots/TSITabSlots/capture.py`` maintains hardware and
Action selection, SOI context, execution status, and the latest Artifact
record. The acquisition is dispatched through the plugin execution
interface and the result is tracked through operation and Artifact
metadata. Explicit SOI linkage uses ``signalAnalysisSoiUpdate`` with the
Artifact and operation identifiers. See :doc:`../../architecture/artifacts`
and :doc:`../../architecture/execution`.
