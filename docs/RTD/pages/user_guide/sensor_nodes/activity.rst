=============
Node Activity
=============

Activity provides a read-only view of the selected Sensor Node's
current activity, operation parameters and allocated resources,
recent log entries and alerts. This allows an operator to inspect
a node without assuming that it runs only a single task at a time.

.. SCREENSHOT TODO: Activity with two concurrent Operations, selected
   operation parameters, resource details, and recent log entries.

Node Summary and Operations
===========================

Select an online Sensor Node. The **Node Summary** displays available
node identity, connection type, status and related information from
the Dashboard's node state. The current activity area displays
operation entries representing active work at the node.

Select an operation row to inspect its **Parameters** and
**Resources**. Parameters describe the requested configuration;
resource rows show declared type, name and identifier of the reported
resources. These help diagnose incompatible concurrent tasks or
confirm which hardware an Operation has requested. The list is a
framework activity snapshot, not an operating-system process
enumeration or a complete list of every resource in the computer.

Use **Refresh** to request another activity snapshot. The status and
operation entries are node-specific; selecting a different node resets
the displayed context. The full operation and recent-log snapshot is
requested for IP/local nodes; the Activity Refresh control does not
request these snapshots over Meshtastic. Operation control is provided
by the applicable
execution workspace or Tactical rather than editing this read-only table.

Alerts and Node Logs
====================

The Alerts area presents time, type and summary of reported events.
Unread activity can be reflected in the Dashboard's notification
indicators. **Clear** clears the transient alert display; it is not
a deletion of all persistent log records or evidence.

The log area presents recent node log entries with time, level and
message. An activity refresh requests a bounded recent log sample
(the Dashboard requests up to 100 entries), not the node's entire
historical log. The separate :doc:`../log` workspace reads the
Dashboard's configured system log file and has different scope.

Activity Implementation
=======================

``fissure/Dashboard/Slots/SensorNodesTabSlots.py`` implements
the activity views, selected-node gate, unread alert indicators and
``refreshSensorNodeActivity`` request. Sensor Node callbacks return
operation and resource details and recent log entries. The node's
operation registry is the authoritative source of active operation
information; Dashboard summaries are views of that information.
See :doc:`../../architecture/execution`.
