============================
Communications and Data Flow
============================

FISSURE uses message-oriented communications to coordinate runtime components.
There are different paths for control messages, liveness/state reporting,
and file transfers.

Control Messages
================

Normal IP-based framework control uses ZeroMQ (ZMQ). The communication layer
provides different socket arrangements for Dashboard and Sensor Node connections:

.. list-table::
   :header-rows: 1
   :widths: 30 30 40

   * - Connection
     - Socket arrangement
     - Transport
   * - Dashboard to HIPRFISR
     - PAIR / PAIR
     - Local IPC or remote TCP
   * - Sensor Nodes to HIPRFISR
     - DEALER / ROUTER
     - Remote TCP or local IPC
   * - Optional external backend clients
     - DEALER / ROUTER
     - Configured backend interface

HIPRFISR uses separate sockets for the Dashboard, optional backend clients,
and Sensor Nodes. The backend interface is not required to launch the core
runtime.

For the normal command transport, ``FissureZMQNode`` encodes messages as JSON
and dispatches received commands through callbacks. A typical command has
these fields:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Field
     - Meaning
   * - ``Identifier``
     - Identifies the sending component.
   * - ``MessageName``
     - Names the framework message or operation to handle.
   * - ``Parameters``
     - Arguments or structured payload for the receiving callback.
   * - ``Type``
     - Message class, such as Commands or Status.

Components maintain tables of registered callback functions. A command's name
resolves to the receiving component's callback, which handles the supplied
parameters, updates state, or routes a related message to the next component.

An ordinary workflow can be summarized as::

    UI interaction
      -> Dashboard Backend command
      -> HIPRFISR callback
      -> Sensor Node callback
      -> Action / Operation
      -> result callback
      -> HIPRFISR
      -> Dashboard callback and presentation

Certain workflows execute locally or originate from Autorun, an external
integration, or a hub-hosted service rather than a Dashboard button.

Heartbeat and Connection State
==============================

The IP communication classes separate heartbeat traffic from normal message
traffic. Nodes send periodic information about their identity and current
state; HIPRFISR uses it to maintain the registry and detect changes in
connection status.

Reported and normalized node-state information includes:

- UUID, nickname, callsign, network type, and IP information.
- Last-seen time, reporting interval, and connection state.
- Runtime status, Autorun state, and version.
- Position, source, timestamp, validity, and stale indicators.

HIPRFISR sends a normalized public node record to the Dashboard through
``nodeStateUpdate`` independently of CoT publication.

A node UUID is the logical identity used by FISSURE workflows. A ZMQ socket
identity is a routing identifier and can change between sessions. Meshtastic
also uses transport-specific short identifiers.

Supported IP connections use ZMQ CURVE certificate configuration. This does
not imply that every external integration uses the same authentication
mechanism.

Meshtastic
==========

FISSURE provides a distinct Meshtastic transport for selected Sensor Node
control and state functions. It uses low-throughput callback paths and
serial connections, rather than normal IP ZMQ sockets.

Meshtastic is not a drop-in replacement for every IP-based capability.
For example, the current native structured Detection return path is
implemented for IP nodes, and managed Artifact file transfers use their own
IP-based binary transport.

Listening Posts can also use Meshtastic as an external input, which is
distinct from a Sensor Node connected through Meshtastic.

Artifact Transfer Plane
=======================

Artifact manifests and transfer requests use the regular command path. The
file bytes use a dedicated binary ROUTER/DEALER transport with separate
connections, registered peers, transfer IDs, and chunked multipart messages.

For the current source, the Sensor Node IP heartbeat and message ports are
6100 and 6101, respectively; the Artifact binary endpoint uses 6102.
Dashboard-to-hub addresses depend on deployment (the remote server defaults
are 5051 for heartbeat and 5052 for messages). Local control links use IPC
where configured; the Artifact binary endpoint uses TCP, including loopback
for a local connection.

See :doc:`artifacts` for manifests, verification, and file storage.

External Interfaces
===================

TAK, Listening Posts, and supported media or external-tool connections have
their own interface implementations and configurations, rather than being
alternate encodings of every FISSURE command.

TAK publication derives from supported native state or explicit CoT events.
Neither a TAK connection nor an external display replaces the internal
FISSURE state model.

Communications Source Files
===========================

- ``fissure/comms/Address.py`` (IPC and network addresses).
- ``fissure/comms/FissureZMQNode.py`` and ``constants.py`` (sockets,
  message fields, callback dispatch, and authentication).
- ``fissure/comms/FissureMeshtasticNode.py`` and ``*CallbacksLT.py``
  under ``fissure/callbacks/`` (low-throughput transport).
- ``fissure/Server/HiprFisr.py`` (hub sockets, registry, heartbeat
  handling, and external connections).
- ``fissure/callbacks/DashboardCallbacks.py``, ``HiprFisrCallbacks.py``
  and ``SensorNodeCallbacks.py`` (normal message handlers).
- ``fissure/comms/ArtifactTransfer.py`` (separate binary channels).
