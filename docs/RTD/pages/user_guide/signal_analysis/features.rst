========
Features
========

Features extracts numerical characteristics from IQ recordings for signal
comparison, dataset preparation and classification. A feature is a
measurement derived from the samples rather than an identifier or decoded
message. Features can be computed from several files in one run, allowing
an analyst to compare individual conditioned bursts or larger recordings.

.. SCREENSHOT TODO: Features with input files, selected profile, Action
   customization, and a results table containing several feature columns.

Selecting Input and Features
============================

Choose **Files**, **Folder**, or **Artifact** as the input source.
Select the applicable SOI context for managed evidence, the files to process,
and the input data type. Directory input supports extension filtering;
the preview control lets the analyst examine the selected IQ file.

The local node supports file and folder inputs. If a remote Sensor Node is
selected, the Dashboard restricts input to managed Artifacts and the
destination to Artifact. This avoids assuming that a filepath on the
Dashboard computer exists on the remote node.

The method area offers these feature profiles:

- **Time Domain**
- **Frequency Domain**
- **Time + Frequency**
- **All Available**
- **Custom**

Query available Actions, choose an appropriate Action and customize its
parameters. Profiles assist with choosing the set of features to calculate;
the plugin ultimately defines the supported options and computation.
The Base plugin supplies methods for time-domain, frequency-domain,
combined and custom selection.

Base Feature Definitions
========================

The Base implementation provides 24 features. Time-domain quantities are
calculated from the samples; magnitude-based statistics are used for
several complex-valued measurements. Frequency-domain features use a
power spectrum calculated with a SciPy FFT. The following table is the
feature vocabulary used by that implementation.

.. list-table::
   :header-rows: 1
   :widths: 42 58

   * - Feature
     - Interpretation
   * - Mean
     - Arithmetic sample mean (real component returned for complex mean).
   * - Max
     - Maximum real sample or maximum magnitude for complex data.
   * - Peak
     - Maximum absolute sample magnitude.
   * - Peak to Peak
     - Difference between largest and smallest values (magnitudes for
       complex data).
   * - RMS
     - Root mean square of the samples or complex magnitudes.
   * - Variance / Standard Deviation
     - Spread of the samples around their mean.
   * - Power
     - Mean squared magnitude, or mean squared real sample value.
   * - Crest Factor
     - Peak magnitude divided by RMS.
   * - Pulse Indicator
     - Peak magnitude divided by mean magnitude for complex input
       (mean sample for real input).
   * - Margin
     - Peak magnitude divided by the squared mean of square roots of
       magnitudes.
   * - Kurtosis / Skewness
     - Distribution shape statistics from SciPy; complex input uses
       magnitude.
   * - Zero Crossings
     - Sign changes, summed across I and Q for complex input.
   * - Samples
     - Number of samples in the input.
   * - Mean of Band Power Spectrum
     - Mean value of the computed spectral power array.
   * - Max of Band Power Spectrum
     - Maximum spectral power value.
   * - Sum of Total Band Power
     - Sum of spectral power values.
   * - Peak of Band Power
     - Maximum absolute spectral power value.
   * - Variance of Band Power
     - Variance of spectral power values.
   * - Standard Deviation of Band Power
     - Standard deviation of spectral power values.
   * - Skewness of Band Power
     - Skewness of the spectral power distribution.
   * - Kurtosis of Band Power
     - Kurtosis of the spectral power distribution.
   * - Relative Spectral Peak per Band
     - Maximum spectral power divided by mean spectral power.

For the Base FFT implementation, the transform length is selected using
SciPy's next fast length and the squared FFT magnitudes are divided by the
input sample count. These are numerical descriptors of the digital input;
they are not calibrated RF power measurements or independently defined
physical channel measurements. Some features can coincide or be strongly
correlated. Invalid non-finite numerical values are represented as null
rather than valid measurements. Feature extraction is sensitive to sample
format, normalization, recording length, receiver settings, and
segmentation. Compare equivalent inputs when building a dataset.

Execution and Results
=====================

Choose **Local Results** or **Artifact** as the destination and start
processing. The result associates feature values with the corresponding
input file. The table's feature columns depend on the returned feature
names rather than being a single hard-coded feature schema. When using
managed output, download the Artifact to access the resulting content
locally.

The results tools allow an analyst to:

- Preview the selected input IQ data.
- Export the feature results as CSV or JSON.
- Plot a feature across inputs, or plot its value distribution.
- Open the locally available result folder.
- Link the Feature Analysis Artifact to an existing SOI or create a new
  SOI. This requires Artifact output rather than only Local Results.

.. SCREENSHOT TODO: Feature distribution and individual feature plots with
   a representative batch of input recordings.

The Base operation writes ``tsi_features.json``, which preserves per-file
result records and can serve as input for :doc:`classifier`. Save related
metadata and retain input evidence to make the feature values interpretable.

Feature Extraction Implementation
=================================

``fissure/Dashboard/Slots/TSITabSlots/feature_extractor.py`` implements
the profile, input, and schema controls, Action dispatch, progress,
Artifact handling, result table and plots.
``Plugins/Base/operations/feature_extraction.py`` resolves feature sets,
reads the IQ data, computes measurements using NumPy and SciPy, and writes
the feature-analysis result. Base feature Actions in
``Plugins/Base/actions.py`` select profiles and dispatch this Operation.
Managed input records carry Artifact identifiers and file information,
rather than sending Dashboard-local cache paths to remote nodes.
