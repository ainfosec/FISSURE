============================
Extending Framework Services
============================

Plugins are the preferred extension mechanism for new node
capabilities. Some work nevertheless belongs to a shared
framework service: common state, transport, Artifact
management, reusable Library or hardware access, hub-hosted
integration, or an operator workflow used across many plugins.

Locate the Existing Path
========================

Start with the existing consumer and trace its current call chain.
For example, plugin Action discovery involves:

- The Dashboard's ``queryPluginActions()`` and
  ``queryPluginActionSchema()`` backend methods.
- Corresponding callbacks in ``HiprFisrCallbacks.py`` and
  ``SensorNodeCallbacks.py``, which route the request to the
  relevant node and discover compatible actions/schemas.
- The matching result callbacks and UI population code.

Plugin Operation execution uses the Action dispatch path and
``SensorNode.run_plugin_operation()``. Lifecycle and state
updates follow the existing callback paths, including
``pluginOperationState()``; use the per-operation stop request,
not a separate global execution flag.

See :doc:`../architecture/communications` and
:doc:`../plugins/operations` for the detailed boundaries.

A new shared message or record should have clear ownership,
identity, schema, validation and consumers. Reuse the existing
messages and callbacks before creating additional framework
primitives. Consider how the state behaves with more than one
node, with the Dashboard disconnected, and when an Operation
completes while another Operation remains active.

Shared Data and Persistence
===========================

The information model distinguishes Sensor Nodes, SOIs, Targets,
Detections, Artifacts, Findings, Alerts and Recommendations.
Choose the record that expresses the result rather than
introducing a parallel data type with nearly identical meaning.

For evidence and generated files, use the Artifact system,
including its owner and operation identity, managed file paths,
metadata and transfer services. Observe the distinction between
a local stored Artifact, hub-tracked metadata and a downloaded
Dashboard cache. Review the active execution-context plan
before changing provenance fields.

For Library data, use ``fissure/utils/library.py`` and the
existing cache and database paths. The shared database dump
``db/fissure_db_dump.backup`` provides distributed seed data.
Schema changes should account for deployment, migration,
initialization and cache refresh, not just the active database
on a developer workstation.

Protocol Discovery uses the Library's declarative packet
formats independently of Packet Crafter layouts. Before adding
a rule or definition, inspect its validator and consumers.
Preserve the distinction between measured bits, structural
matches and independently validated protocol evidence.
See :doc:`../user_guide/signal_analysis/protocol_discovery/index`
and the subsystem's AI guidance.

External Information Sources
============================

A Listening Post can be used when a capability's natural
execution location is HIPRFISR and its purpose is persistent
ingestion of external information. It is distinct from an
Operation owned by a Sensor Node.

The hub's ``fissure/ListeningPosts/`` package contains
a base interface, factory, manager and source-specific
implementations. Use the manager's lifecycle, persisted
definitions and result processing. Consider failure recovery,
automatic startup/shutdown and how incoming messages map
to existing FISSURE records.

An external program may also use the backend communications
interface. The repository includes
``examples/external_component.py`` and its README, which
illustrate an optional DEALER client using FISSURE addressing,
heartbeat and message mechanisms against a running HIPRFISR.
The example uses the configured backend address (normally
local IPC) unless given a host.

The example documents the current internal wire protocol,
not a stable public SDK or universally available integration
API. Passing a TCP address to the client does not create
a corresponding TCP listener on the server. Review
authentication, authorized callbacks and network boundaries
before exposing any integration outside the local environment.

Installer and Hardware Contributions
====================================

The installer entries in ``Installer/OS/`` are grouped by OS,
software purpose and default selection. Deployment presets
in ``Installer/Modes/`` select named entries. A change to an
entry name or selection can affect headless, role-specific
and container installations.

A dependency needed only for one plugin can often be scoped
to that package's setup or the relevant optional installer item.
Do not install unnecessary dependencies on every Dashboard
or headless hub. Preserve compatibility with the target
Python/GNU Radio maintenance versions and host-versus-container
responsibilities.

Hardware integration requires more than a label in
``fissure/utils/hardware.py``: verify discovery, configured
device identity, Action compatibility, device access and the
actual workflow implementation. Exclude unavailable combinations
from capability discovery or handle them clearly at runtime.

For instructions about new plugin graph families, see
:doc:`../plugins/hardware_flowgraphs`. For installation behavior
and platform details, see :doc:`../installation`.
