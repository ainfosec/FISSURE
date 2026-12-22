==========
Inspection
==========

Inspection is the interactive workspace for examining recorded RF samples
and documenting observations. It can work with a file on the Dashboard
computer or an IQ file from a managed Artifact. It does not require live
radio acquisition for its built-in plots and measurements.

.. SCREENSHOT TODO: Inspection with a prepared IQ recording, overview and
   detailed waveform, measurement values, and findings.

Preparing a Recording
=====================

Select an SOI for context if applicable, and choose **Artifact** or
**Local File** as the source. For an Artifact, select its IQ file using
the Artifact and file selectors. **Prepare** obtains the necessary local
content, including downloading managed evidence when required. For a
local file, choose the pathname and appropriate recording metadata.

Verify the data type, sample rate and center frequency where known.
Interpreting interleaved I/Q samples with the wrong representation
or rate can produce misleading timing, spectral and amplitude measurements.
The source metadata can supply these values, but raw IQ files do not
inherently encode all acquisition settings.

Inspection presents a recording overview and a detailed view. Select a
region of interest in the overview and use **Zoom to Selection**, **Reset**
or **Full File** to change the region under examination.

Visualizing the Signal
======================

The built-in views support several complementary representations of the
prepared input:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - View
     - What it shows
   * - Time / I-Q
     - In-phase and quadrature sample values over time.
   * - Spectrum
     - Spectral content of the displayed sample region.
   * - Spectrogram
     - Evolution of spectral energy over time.
   * - Magnitude
     - Signal amplitude over time.
   * - IF
     - Instantaneous frequency derived from changes in complex phase.
   * - Phase
     - Phase behavior of the complex signal.
   * - Constellation
     - Distribution of complex samples in the I/Q plane.

These visualizations are interpretations of the recording and display
region, not decoded protocol messages. The displayed representation can
use a bounded number of samples; conclusions about long recordings should
account for the selected region and plotting resolution.

.. SCREENSHOT TODO: Spectrogram and constellation examples of the same
   recording, with applicable sample and frequency metadata visible.

Measurements and Findings
=========================

Time and frequency measurement controls allow the analyst to measure the
difference between selected locations in applicable plots. Use the
selection-based measurement control where the region itself supplies the
measurement bounds. Record useful measurements with **Save as Finding**.

The Findings area also supports manually adding findings, editing details,
saving changes, and deleting entries from the working findings list.
Use **Save to SOI** to record a finding in the selected SOI. A finding is
an interpretation or measurement associated with evidence; it does not
modify the original IQ samples. Include sufficient context to let another
analyst understand the recording, region, observation and uncertainty.

Analysis Actions
================

The Actions area extends the interactive views with plugin-provided
analysis. With a prepared input and an available local Sensor Node, query
applicable Actions, select one, customize its parameters, then start it.
Inspection passes prepared evidence context to the Action; the Action
defines its analysis and result format. The returned result can be viewed
and recorded as a finding when available. The Base plugin includes an IQ
basic analysis Action.

The built-in plots work with local evidence regardless of remote
acquisition origin. The Inspection Analysis Actions panel specifically
requires a local Sensor Node; selecting a remote node is not an instruction
to execute this panel's local analysis on the remote machine.

Inspection Implementation
=========================

``fissure/Dashboard/Slots/TSITabSlots/inspection.py`` implements metadata
resolution, sample reading, views, selection, measurements, local analysis
Action integration, and findings. It associates saved findings with SOI
records through backend requests and can open external analysis tools
where supported. See :doc:`../../architecture/artifacts` for the managed
file lifecycle.
