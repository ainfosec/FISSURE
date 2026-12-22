=================
System Components
=================

Runtime Architecture
====================

The primary components coordinate work without assuming that the Dashboard,
HIPRFISR, and Sensor Nodes share a filesystem, hardware devices, or operating
system installation.

::

    Dashboard
       Frontend / Backend
                |
                | Commands and state
                |
    HIPRFISR (hub) -------- PostgreSQL Library
                |  |------- Listening Posts
                |  |------- TAK integration (optional)
                |  '------- Artifact routing and tracking
                |
                | Commands, observations, node state
                |
       +--------+--------+
       |        |        |
      Node A   Node B   Node C
       |
       +-- Hardware and external tools
       +-- Plugins / Actions / Operations
       +-- GPS / position and local resources
       '-- Local Artifact storage

The Artifact binary transfer plane is separate from the command and heartbeat
paths shown above. See :doc:`communications` and :doc:`artifacts`.

Dashboard
=========

The Dashboard is the PyQt5 user interface. It displays the operational
environment, manages user selections, configures and initiates workflows,
visualizes analytical results, and presents framework state.

The Dashboard separates its user interface from communications:

- The frontend builds the application, connects signals to slots, manages
  dialogs and plots, and initializes workspace controls.
- Slot modules handle user interactions. These are organized by workspace or
  functional area.
- The backend handles the Dashboard's network connection, heartbeat loop,
  outbound commands, incoming callbacks, and local server process management.
- Controllers handle specialized presentation and data retrieval, including
  SOI evidence, Target data, and Artifact downloads.

Some analysis tools operate directly on local data in the Dashboard. Hardware
and plugin execution intended for a Sensor Node is dispatched through the
framework rather than assuming that the hardware is attached to the Dashboard
computer.

The Dashboard maintains UI state and presentation caches, which are distinct
from HIPRFISR's authoritative shared SOI, Target, and node records.

HIPRFISR
========

HIPRFISR is the central coordination component. It receives requests from the
Dashboard, addresses the relevant Sensor Nodes, handles returned information,
and distributes results and state to connected clients.

Its responsibilities include:

- Managing the Sensor Node registry, logical node identities, connection
  information, and normalized heartbeat-derived state.
- Routing node commands, plugin queries, execution requests, and results.
- Maintaining cumulative SOI and Target records during operation.
- Coordinating Artifact manifest tracking and file transfer routing.
- Accessing the shared PostgreSQL Library and distributing its cache.
- Hosting and managing configured Listening Posts.
- Coordinating supported Target geolocation sessions and optional TAK integration.

HIPRFISR starts its communication services and background tasks independently
of the Dashboard when launched in remote/headless mode. In local GUI use, the
Dashboard can start a local HIPRFISR process.

Sensor Nodes
============

A Sensor Node executes capabilities in the environment where the required
hardware, software, and local data are available. It is responsible for:

- Maintaining a logical UUID and communicating its runtime state.
- Managing local hardware resources, position information, and software tools.
- Discovering installed plugins and responding to Action and schema queries.
- Executing plugin Operations, tracking individual instances, and handling
  lifecycle and stop requests.
- Creating and indexing managed Artifacts and notifying HIPRFISR of them.
- Running configured Autorun workflows.

A local Sensor Node is still a separate runtime. The Dashboard's Launch Local
Node control starts a Sensor Node process. Remote Sensor Nodes must have the
appropriate capabilities installed on their own computers.

Support for a particular Action depends on installed plugins, their declared
requirements, node configuration, and available hardware and software.

Listening Posts
===============

Listening Posts are hub-hosted external-input integrations, not Sensor Node
plugin Operations. HIPRFISR owns their saved definitions, runtime services,
and autostart behavior.

The runtime factory supports TCP/UDP, ZMQ SUB, Website Poller, Serial Port,
Filesystem, MQTT, and Meshtastic Listening Posts. These are distinct from
FISSURE's command sockets or the Meshtastic Sensor Node transport.

The Dashboard presents Listening Post configuration and activity under
Targets & Actions.

TAK Integration
===============

HIPRFISR owns the primary TAK client and its connection lifecycle. Supported
FISSURE data and events can be represented as Cursor on Target (CoT) messages
for compatible external situational-awareness systems.

The hub supports auto, manual, and disabled connection modes. Native FISSURE
state is maintained and forwarded independently of TAK where applicable.
A TAK Server is not required for the Dashboard to present native node,
Target, or Detection information.

External TAK clients are integrations rather than authoritative stores for
FISSURE's internal data model.

Component Source Files
======================

- ``fissure/Dashboard/__main__.py``, ``Frontend.py``, ``Backend.py`` and
  ``Slots/`` (Dashboard runtime and workspace interactions).
- ``fissure/Dashboard/Slots/TopBarSlots.py`` (local Sensor Node process).
- ``fissure/Server/__main__.py`` and ``HiprFisr.py`` (hub startup and runtime).
- ``fissure/Sensor_Node/SensorNode.py`` (Sensor Node runtime).
- ``fissure/ListeningPosts/manager.py`` and ``factory.py`` (Listening Post
  definitions, lifecycle, and transport implementations).
- ``fissure/utils/tak_messages.py`` and ``cot_utils.py`` (TAK-related
  message handling and representation).
