=============
Log Workspace
=============

The Log workspace provides access to the active system log file on the
Dashboard computer and an editor for taking session notes. It is
useful for reviewing execution events, diagnosing software issues and
assembling a record of an investigation or test session.

.. SCREENSHOT TODO: Log workspace showing filtering options, representative
   non-sensitive log entries and session notes.

Reading and Filtering
=====================

The system log view reads the file associated with the Dashboard logger's
configured file handler. It may contain entries for multiple components
when they write to the same file, but it is not a central aggregation
of every remote node's logs. For a selected node's recent operational log
and current activity, use :doc:`sensor_nodes/activity`.

The Log tab provides two filter groups and corresponding Refresh controls.

- The exclusion group removes lines matching any checked category.
- The inclusion group displays lines matching any checked category.

Categories include heartbeats, HIPRFISR, Sensor Node, Dashboard,
DEBUG, INFO, WARNING and ERROR. The filter implementation matches
component names, heartbeat text and severity markers in log lines.
Filters affect the displayed text rather than altering the source file.
Use the appropriate Refresh control after changing selections.

If the active logger has no file handler, or its log file is unavailable,
the workspace reports the problem rather than silently using an unrelated
file. **Options** opens the Dashboard Options dialog for logging-level
configuration.

Session Notes and Export
========================

Use the Session Notes text area to document relevant decisions,
observations, test conditions and other context that is not captured
by the automatic log messages.

The **Save as** control exports a log file containing the selected
System Log and/or Session Notes sections. System Log export reads
the full underlying active log, not just the currently filtered
display. The export cannot overwrite the active log file through
this control. The default destination is the Session Logs directory
under FISSURE's Logs directory.

Logs may contain operational details, identifiers, file paths,
parameter values, or other information that should not be shared
publicly. Review exports and notes before distributing them.

Log Implementation
==================

``fissure/Dashboard/Slots/LogTabSlots.py`` resolves the configured
log path using ``fissure.utils.get_log_file_path``, applies
inclusion/exclusion filtering and exports selected sections.
Logging configuration and file-handler resolution are implemented
in ``fissure/utils/common.py``. The Dashboard log file remains a
separate information source from native Detections, SOIs, Targets,
and managed Artifacts.
