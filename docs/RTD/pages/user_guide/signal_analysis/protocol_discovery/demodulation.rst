============
Demodulation
============

Demodulation recovers candidate bits from locally available IQ samples
using built-in basic OOK/ASK and binary FSK methods. It is an exploratory
analysis tool for signals whose parameters may not be known, rather than
a universal receiver for all modulation types.

.. SCREENSHOT TODO: Demodulation with prepared IQ, detected region, symbol
   and bit plots, and advanced settings visible.

Preparing Input and Estimating Parameters
=========================================

Choose an optional SOI context, an Artifact or local IQ file, and select
**Prepare**. Managed files that must be downloaded are prepared for local
processing. Check the input data type and sample rate. Select the signal
region of interest rather than assuming all samples in the recording
belong to one transmission.

The method choices are:

- **Auto (basic OOK/2-FSK trial)**: considers basic OOK and binary FSK
  candidates and estimates which method is supported by the signal.
- **OOK / ASK**: uses the signal magnitude for level and timing analysis.
- **2-FSK**: uses phase/frequency behavior to discriminate binary levels.

Use **Estimate** to estimate applicable signal parameters and
**Demodulate** to recover a bit candidate. Advanced settings allow
automatic or manually overridden parameters such as symbol timing,
threshold and other applicable settings for the method. Use the
plots to evaluate the recovered candidate; poor timing, frequency
offset, noise, or incorrect modulation assumptions can cause bit errors.

Interpreting Results
====================

The signal-region display, symbols, bits, spectrum, spectrogram and
constellation support examination of the estimated signal behavior.
The bit representation can be displayed as bits, hexadecimal or ASCII
with grouping options. Adjust the selection or applicable demodulation
parameters and compare the new result against the evidence.

Auto selection is an unverified candidate. Verify the timing and levels,
and examine subsequent framing or independent protocol checks before
concluding that the signal was successfully decoded. A phase or amplitude
pattern alone does not establish the protocol.

Use **Open in Inspection** for further IQ examination and the
Bitstream & Framing transfer to investigate the recovered bits without
requiring a second IQ import.

Demodulation Implementation
===========================

The Dashboard implementation is
``fissure/Dashboard/Slots/TSITabSlots/pd_demodulation.py``.
``fissure/utils/protocol_demodulation.py`` contains active-region detection,
timing estimation, OOK/FSK candidate recovery, and retiming of cached
candidates. The result retains sample positions and analysis context that
can be carried into framing. These methods run locally on sample arrays,
not as an independent remote Sensor Node operation.
