========
Detector
========

Detector runs structured signal-detection Actions and displays their reported
observations. Unlike a graphical Survey, it provides a result list that can
be searched, examined, and promoted to investigation records. Detection
capabilities depend on the selected Sensor Node, radio, and installed
plugins.

.. SCREENSHOT TODO: Detector running a supported detection method with
   active results and the frequency/time visualization.

Configuring Detection
=====================

Select an online Sensor Node and its appropriate hardware. **Query Actions**
discovers compatible detection Actions; select a method and Action, then
use **Customize** to obtain and edit its parameters. A fixed-frequency
detector, scan detector, and hardware-specific spectrum sweep can require
different parameter sets. The Base plugin includes fixed and scan detection,
HackRF sweep detection, RTL power detection, and LFM beacon detection
implementations.

Start the configured Action to receive observations as the operation runs.
Stop the specific running operation when the desired observation period
is complete. A configured Action is not a guarantee of detection: receiver
settings, signal bandwidth, threshold, dwell time and radio capability affect
the result.

Reviewing Detector Results
==========================

The results table presents observations including frequency in MHz, reported
power in dB, and observation time. A frequency/time visualization helps
locate activity over the observation period. Search the received results
and use the blacklist controls to manage unwanted frequency regions.
The detection entries represent observations, not confirmed signal types
or unique physical emitters. Reported power is method-dependent and should
not automatically be treated as calibrated received power.

Select a result to access context and promotion controls:

- **Promote to SOI** creates or associates a signal investigation record
  from the selected Detection.
- **Promote to Target** requests entity-focused promotion of that Detection.

Promotion sends the complete selected observation to HIPRFISR for record
handling, preserving its source context. To review or acquire further
evidence, continue in :doc:`sois` or :doc:`capture`.

Detector Implementation
=======================

The Dashboard handlers and result visualization are in
``fissure/Dashboard/Slots/TSITabSlots/detector.py``. Detection Actions and
their Operations are implemented in plugins; examples are
``Plugins/Base/actions.py`` and the detection Operations in
``Plugins/Base/operations/``. The Dashboard does not implement all detector
algorithms itself. Both promotion buttons call the shared
``promoteDetection`` backend request with the selected Detection and intended
destination. See :doc:`../../architecture/information_model`.
