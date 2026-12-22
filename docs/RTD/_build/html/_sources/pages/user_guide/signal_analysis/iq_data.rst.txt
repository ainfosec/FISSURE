=======
IQ Data
=======

IQ Data provides a collection of file-oriented tools for manipulating,
converting and examining sample data. It is useful for preparing a
recording for analysis, making derived files, comparing samples, and
working with datasets independently of live hardware.

.. SCREENSHOT TODO: IQ Data with the Crop panel, shared file and Artifact
   browser, plot, and complete rows of tool buttons.

Shared File and Plot Controls
=============================

The shared file browser provides access to locally available recordings and
managed Artifacts. Select the appropriate file, use the available
download/access controls for managed evidence, choose its data type and
load the samples into the plot. File controls provide access to local
folders, refresh, rename and delete operations, and associated SigMF
information where applicable.

The plot supports sample range selection, cursor measurements and
signal representations such as magnitude, frequency spectrum,
instantaneous frequency, spectrogram, and phase. The tool area also
offers elementary sample transformations and links to installed
external analysis tools when their prerequisites are available.

These are file-oriented tools: confirm the binary sample format and
sample rate, and choose a separate output path whenever a transformation
could overwrite source data. Several transformations operate on raw
samples and do not automatically preserve every source metadata
attribute. Keep original capture evidence and record processing settings
for reproducibility.

IQ Data Tools
=============

The tool buttons change the working tool panel without changing the
shared file and plotting interface.

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Tool
     - Function
   * - Crop
     - Extract a selected sample range from a file into a new recording.
   * - Append
     - Concatenate IQ files in the selected order, optionally adding
       zero-valued samples before and after each file.
   * - Convert
     - Convert selected sample files between supported numeric sample
       representations.
   * - Normalize
     - Scale sample values to a specified output range.
   * - Resample
     - Transform a file from an original sample rate to a requested new
       sample rate; complex data is processed as I and Q components.
   * - Strip
     - Remove leading or trailing samples below an amplitude threshold
       from selected IQ files; an overwrite option modifies the input.
   * - Split
     - Divide an input file into multiple output files.
   * - Endianness
     - Change byte order of samples in selected files.
   * - Transfer
     - Copy directory contents to a destination folder, including nested
       directories.
   * - Overlap
     - Plot two stored sample arrays together with offsets for visual
       comparison; the shorter array is zero-padded for display.
   * - Timeslot
     - Insert zero-valued samples between separated bursts to arrange
       them into evenly spaced timeslots.
   * - OFDM
     - Examine OFDM symbol and cyclic-prefix regions, magnitude, phase,
       and constellation behavior of selected subcarriers.
   * - OOK
     - Generate and preview a synthetic on/off-keyed sample recording
       and save it to a file for offline analysis.

Tool capabilities depend on input format and the particular operation.
For example, Timeslot expects complex float samples with existing
zero-separated burst boundaries; it is not a general-purpose automatic
burst detector. OFDM views require meaningful FFT/symbol and subcarrier
parameters rather than automatically identifying an arbitrary OFDM signal.

.. SCREENSHOT TODO: Example OFDM subcarrier visualization and an IQ Data
   transformation panel with input and output files identified.

IQ Data Implementation
======================

The file utilities and plotting handlers reside in
``fissure/Dashboard/Slots/IQDataTabSlots.py``. They use the selected
data representation, local file paths, and tool-specific settings
to operate on samples, including NumPy and SciPy processing where
applicable. This is distinct from the Conditioner and Features
workspaces, which dispatch configurable plugin Actions to a Sensor Node.
