===============
Signal Analysis
===============

Signal Analysis is the investigative workspace for radio-frequency signals.
It brings together live observation, IQ acquisition, offline characterization,
classification, and protocol analysis. A Signal of Interest (SOI) provides
a place to collect observations, evidence, and analyst findings across those
activities; a recording or a detection does not have to belong to an SOI
before it can be investigated.

.. SCREENSHOT TODO: Signal Analysis workspace with the complete row of tabs.

A Typical Investigation
=======================

There is no mandatory sequence of tabs. For example, an analyst can:

#. Survey a band of interest or run a Detector on a selected Sensor Node.
#. Promote an interesting observation to an SOI, or create one manually.
#. Capture IQ samples using an appropriate acquisition Action.
#. Inspect the capture and record measurements or findings.
#. Condition recordings into useful segments and extract numerical features.
#. Compare evidence against Library information or run a classification Action.
#. Recover bits and investigate message framing, packet fields and integrity
   checks in Protocol Discovery.

An existing IQ file or bitstream can also be the starting point. IQ Data
provides independent tools to manipulate and prepare recordings.

Some activities execute on the selected Sensor Node through the plugin
Action interface; others operate on files available to the Dashboard.
The method, hardware, input availability, and destination determine what can
run locally or remotely. For node-based workflows, select the node first,
query its available Actions, and customize the parameters for the chosen
Action. An Artifact is managed evidence, not an arbitrary pathname on a
remote computer. When a workspace requires local processing of a remote
Artifact, prepare or download it through the provided controls.

See :doc:`../../architecture/information_model`,
:doc:`../../architecture/artifacts`, and :doc:`../../architecture/execution`
for the shared records and execution lifecycle.

.. toctree::
   :maxdepth: 2

   sois
   survey
   detector
   capture
   inspection
   conditioner
   features
   classifier
   protocol_discovery/index
   iq_data
