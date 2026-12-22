====================
Library and Database
====================

The FISSURE Library contains reusable signal and protocol information and
associated resources. It differs from runtime SOIs, Targets, Detections,
and managed Artifacts, which represent current observations, investigations,
or execution results.

PostgreSQL Library
===================

FISSURE uses PostgreSQL for its structured Library data. The repository
contains a database backup used by the installer, and the Docker Compose
configuration defines a PostgreSQL service and an optional database
administration interface.

HIPRFISR starts the database container as part of its initialization.
The Library utility module establishes database connections using the
environment configuration, provides query and update functions, and
creates a cache of data needed by the Dashboard.

Library records can describe:

- Protocols, modulation types, and signal descriptions.
- Packet types and packet field definitions.
- Declarative packet formats used by current Protocol Discovery.
- References to compatible demodulation flow graphs.
- Archive collections and favorites.

Cache Distribution
==================

During startup and refresh, the Dashboard backend requests Library data
from HIPRFISR. The hub calls the Library cache function and returns the
result through the framework's command channel.
The Dashboard backend stores the returned data for its local UI and
analytical consumers.

The current Dashboard cache includes ``archive_collection``,
``archive_favorites``, ``protocols``, ``demodulation_flow_graphs``,
``modulation_types``, ``packet_types``, ``packet_formats``, and ``soi_data``.

The cache is a representation of data retrieved from the database, not
a replacement for the database. For applicable framework-managed changes,
HIPRFISR can return a refreshed cache so the Dashboard displays the
updated information.

Packet Reference Data
=====================

The Library distinguishes packet-type records, which can be used for
packet and field reference information, from declarative packet-format
definitions used for supported identification and validation in Protocol
Discovery.

Only enabled packet-format profiles are loaded into the current
Dashboard cache. Protocol Discovery can compare recovered bit sequences
against these definitions, applying supported validation rules and
showing candidate fields and evidence. A candidate match is not
necessarily a confirmed identity for every signal from that protocol.

See the Protocol Discovery development guidance and current processing
implementation for schema requirements and validation behavior.

Other Data Stores
=================

The Library is one part of the overall FISSURE data architecture.

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Data
     - Location or owner
   * - Shared Library reference records
     - PostgreSQL database, coordinated through HIPRFISR
   * - Runtime node, SOI, and Target information
     - HIPRFISR runtime state; Targets initialized from YAML
   * - Listening Post definitions
     - Persisted YAML at HIPRFISR
   * - Artifact manifests and files
     - Sensor Node, hub tracker, and verified file caches
   * - Application and node settings
     - YAML configuration files
   * - Signal files, reference documents, tools, generated logs
     - Relevant files and directories on the computer that owns them

The existence of a database for Library information does not mean that
all shared operational state is stored in PostgreSQL.

See :doc:`information_model` and :doc:`artifacts` for details about the
shared runtime data and managed output paths.

Library Source Files
====================

- ``fissure/utils/library.py`` (database access and cache contents).
- ``fissure/callbacks/HiprFisrCallbacks.py``: ``retrieveDatabaseCache``
  and applicable Library update handlers.
- ``fissure/Dashboard/Backend.py``: Library request interface.
- ``fissure/callbacks/DashboardCallbacks.py``:
  ``retrieveDatabaseCacheReturn``.
- ``fissure/utils/protocol_packet_formats.py`` (declarative format
  validation and matching).
- ``db/fissure_db_dump.backup``, ``docker-compose.yml``,
  and ``example.env`` (database distribution and configuration).
