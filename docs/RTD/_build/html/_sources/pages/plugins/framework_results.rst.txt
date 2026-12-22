===============================
Framework Callbacks and Results
===============================

A plugin can produce data that is meaningful elsewhere in FISSURE
without creating its own transport or database. The base Operation
accepts standard callbacks and services supplied by the executing
Sensor Node. Use the established service that represents the intended
output, so the framework can coordinate appropriate presentation and
relationships across its workspaces.

Standard Framework Interfaces
=============================

The runner injects the following standard values when present in the
constructor signature. The Operation should pass the values it uses
to ``super().__init__(...)``.

.. list-table::
   :header-rows: 1
   :widths: 32 68

   * - Input
     - Intended purpose
   * - ``node_uid``, ``logger``
     - Executing Sensor Node identity and logging context.
   * - ``alert_callback``
     - Report an alert for operator attention.
   * - ``detection_callback``
     - Report a structured observation.
   * - ``target_callback``
     - Submit a patch for the corresponding entity record at HIPRFISR,
       optionally with history and evidence.
   * - ``soi_callback``
     - Report an SOI record update with signal context and applicable
       evidence.
   * - ``recommendation_callback``
     - Attach a proposed follow-on Action to a Target.
   * - ``status_callback``
     - Report operation-scoped status or progress.
   * - ``inspection_callback``
     - Supply structured results to the Inspection workflow.
   * - ``position_callback``
     - Request the current Sensor Node position snapshot.
   * - ``tak_cot_callback``
     - Explicit generic CoT output when a higher-level native data
       type is not the correct representation.
   * - ``artifact_manager``
     - Framework service for managed file storage/registration.

See :doc:`../architecture/information_model` for the meaning of
the shared records. Do not use an Alert, for example, as a substitute
for a native Detection that must appear in Detection and SOI workflows.
Likewise an explicit generic CoT pin does not itself create a
native Target or an Activity alert.

Callback Data Contracts
=======================

Inspect the actual bound methods in ``fissure/Sensor_Node/SensorNode.py``
before constructing a callback payload. The callback signatures are
not interchangeable. Examples of current method shapes:

.. list-table::
   :header-rows: 1
   :widths: 37 63

   * - Sensor Node method
     - Arguments and result context
   * - ``send_alert``
     - Node UID, operation ID, message and optional logger.
   * - ``send_detection``
     - Structured Detection dictionary.
   * - ``send_target_patch``
     - Target ID, patch dictionary, optional history entry and Artifact ID.
   * - ``send_soi_update``
     - Node UID, SOI ID, frequency, status, applicable operation and
       Artifact IDs, summary and optional location/time.
   * - ``send_recommendation``
     - Target ID and recommendation dictionary.
   * - ``send_inspection``
     - Node UID, operation ID, structured inspection dictionary,
       final flag and optional logger.
   * - ``send_tak_cot``
     - CoT-oriented dictionary representing the intended event, track
       or pin.
   * - ``get_current_position_snapshot``
     - Current cached receiver position information from the node.

The bound status callback supplied by the runner scopes plugin status
text to the Operation. It does not replace the runner's lifecycle
events. A textual status such as "Idle" or "Done" from one plugin
must not be interpreted as the terminal event of every active
Operation on that Sensor Node.

The native Detection path uses structured source and observation
metadata, including identifiers, time, detector type/event, and
method-specific measurements. Include actual measurements with
appropriate units and the RF frequency when known; do not fabricate
missing attributes. A reported object position is distinct from the
position of the receiving sensor. If the Operation needs the latter,
request the framework-owned position snapshot rather than adding
a new GPS polling loop.

For a higher-rate observation stream, bounded callback waits and
appropriate throttling protect execution responsiveness. Throttle
semantically distinct messages independently when necessary. Consider
whether a missing UI result came from parsing, throttling, callback
delivery, transport, record handling or presentation rather than
assuming the radio did not receive anything.

Transport availability differs by result type. For example, structured
Inspection returns are supported on IP Sensor Nodes, and Meshtastic
paths can use compact subsets of the richer IP payloads. A successful
local run does not establish equivalence on all transports.

Managed Artifact Creation
=========================

A managed Artifact represents one logical set of result files with
metadata and provenance. It remains distinct from an arbitrary output
filepath or a plugin-specific JSON result sent as a status message.

For a new Artifact-producing Operation:

#. Obtain its managed files directory through
   ``artifact_manager.create_operation_dir(self.opid)``.
#. Generate the files within this directory.
#. Register the completed result through the Operation's
   ``create_artifact(...)`` helper, including a logical name,
   artifact type and applicable metadata.
#. Check the resulting identifier. An empty identifier indicates
   registration did not succeed.
#. Use that identifier when linking the evidence to an SOI, Target,
   or result that requires that association.

The helper passes the Operation's ``self.opid`` and node source
identity to the manager, which creates the manifest, file IDs,
relative paths, checksums, sizes and associated metadata. The manager
validates that attached files are located within the Operation's
managed storage. It is not sufficient to select an arbitrary path
and label it an Artifact.

Use ``update_artifact(...)`` for additions or metadata updates to an
Artifact owned by the Operation as appropriate. The base helper
checks that the Artifact belongs to the same Operation. Keep the
operation ID used for file generation, result registration, stop,
and lifecycle correlation consistent.

An Operation that returns a collection of results should make the
evidence easy for a human to inspect: prefer a concise TXT, CSV
or Markdown result summary with detailed structured observations
and diagnostics as supplementary files when appropriate. Include
meaningful units, input provenance, result counts and incomplete or
empty results. Avoid creating duplicate evidence files merely to
present one result through multiple interfaces.

The Audio Transcription Operation and RTL433 monitor illustrate the
managed-directory and ``self.create_artifact`` path. The Dummy plugin
is useful for exercising the framework data paths, but individual
test Actions must be reviewed against the current contracts before
copying an implementation. In particular, keep new output aligned
with the runner's operation identity.

See :doc:`../architecture/artifacts` for manifest structure,
tracking and transfers.

Inspection Results
==================

Inspection is a specific contract for an analyst-selected input.
The workflow prepares local evidence, supplies the active
``_fissure_inspection_context`` with the selected file and available
metadata, and supplies the operation ID used for result correlation.
The Action should not make the operator enter a redundant input file
when the prepared selection already supplies it.

Return a structured result through the injected inspection callback,
correlated to the same operation ID. The Dashboard can show the
analysis and turn it into an editable Finding; a saved Finding
can be associated with the selected SOI. Keep optional generated
files in the managed Artifact workflow rather than embedding large
files in the returned Inspection dictionary.

Use representation-appropriate analysis and communicate whether a
property is unobservable, unsupported, uncertain or actually measured.
The Base IQ basic analysis Action and RadarAnalysis provide examples
of the Inspection workflow. See
:doc:`../user_guide/signal_analysis/inspection`.
