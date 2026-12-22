===========
Conditioner
===========

Conditioner prepares IQ recordings for subsequent analysis. It applies a
selected plugin conditioning method to existing files or to samples acquired
from selected frequencies. Burst-oriented methods can isolate useful
portions of larger recordings, producing a collection of individual IQ
files for inspection, feature extraction, or classification.

.. SCREENSHOT TODO: Conditioner showing input files, method customization,
   run configuration and populated results.

Conditioner Inputs
==================

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Source
     - Description
   * - File
     - Select file-based input and specify its sample data type.
   * - Folder
     - Process eligible input files from a directory. Extension controls
       allow selection of all files or specified extensions.
   * - Artifact
     - Select managed IQ evidence and the applicable input file records,
       preserving the source relationship.
   * - Frequencies
     - Request hardware-based conditioning across a table of frequencies
       and acquisition settings.

The frequency table supports manual entries, removal, clearing and
reordering, applying common settings, and importing observations from
Detector or Tactical. It includes frequency, dwell and observation
information. Choose hardware that is compatible with the requested
acquisition Action. Ensure the data type matches the source format.

Local file and folder workflows depend on paths accessible to the local
node. Managed Artifact selection provides the appropriate source context
for node-based processing; do not enter a Dashboard cache pathname as a
remote node's file path.

Conditioning Methods
====================

Select the node and applicable method category, method and hardware.
**Query Actions** retrieves available Actions for the current workflow,
and **Customize** requests the chosen Action's parameters. The method
and compatible hardware determine the available settings.

The Base plugin provides Normal Decay and Power Squelch burst-conditioning
implementations. Normal Decay uses a burst-tagging graph to identify
segments of signal activity. The Power Squelch file conditioning Action
uses a power-based criterion to separate activity. The available
parameters, supported formats and graph implementation depend on the
selected Action and installed GNU Radio environment. These are signal
segmentation methods, not protocol decoders.

For example, use conditioning to isolate individual transmissions in a
long IQ recording before calculating features. Review resulting bursts
to ensure noise, clipped activity or excessive segmentation has not
compromised their usefulness.

Processing and Output
=====================

The run area controls output destination, format, and processing status.
The **Local Folder** destination is for locally accessible output;
**Artifact** creates framework-managed evidence. Formats include:

- Raw IQ Files
- SigMF Files
- Raw IQ Zip Bundle
- SigMF Zip Bundle

Start the configured Action and monitor the progress and status; the
available controls depend on the selected source and node. A managed result
can be downloaded using the Artifact control. Bundled outputs are useful
when several conditioned files should travel together, while SigMF metadata
provides context for interpreting sample data.

Results and Follow-on Analysis
==============================

The results table identifies the produced files and information such
as size, sample count, format, sample rate, saturation indicator, source,
and notes. The saturation check is a sample-level diagnostic, not a
complete assessment of capture quality.

Select a result to preview its IQ data. For locally available editable
results, file controls support operations such as stripping, refreshing
metadata and deleting files. Export the results table to CSV or open
the result folder. Use SOI promotion to associate qualified results
with signal investigations when enabled for the current output.
Managed Artifact results are read-only in this workspace, including when
locally cached. Preview requires a downloaded or local Artifact; export
and promotion can also use remote Artifact metadata. Opening the ordinary
output folder and modifying result files are Local Folder operations.

.. SCREENSHOT TODO: Conditioned burst preview and output file table with
   representative sample counts and saturation status.

Conditioner Implementation
==========================

``fissure/Dashboard/Slots/TSITabSlots/conditioner.py`` handles the input and
method selection, schema controls, run dispatch, result metadata and
locality-dependent file controls. The Base plugin routes hardware-source
conditioning through ``operations/signal_conditioning.py`` and file-source
conditioning through ``operations/signal_conditioning_file.py``. Its
GNU Radio graphs reside beneath
``Plugins/Base/flow_graphs/conditioner_flow_graphs/`` in version- and
source-specific directories. Operations produce output files, record
metadata and, when requested, publish a managed Artifact.
