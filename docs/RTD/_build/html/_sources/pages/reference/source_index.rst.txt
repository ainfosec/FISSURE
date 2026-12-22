======================
Implementation Locator
======================

This is a task-oriented index into the ``Python3`` repository.
Paths are relative to the repository root and are intended as
starting points for source inspection. A feature may span several
components; inspect the relevant callers, callbacks and data
consumers as well as the indicated file.

For the repository's top-level layout, see
:doc:`../architecture/repository_structure`. For the architecture
of each runtime component, see :doc:`../components`.

Framework Boundaries
====================

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Responsibility
     - Main source
   * - Dashboard startup, layout and connection controls
     - ``fissure/Dashboard/__main__.py``, ``Frontend.py``
       and ``Backend.py`` within the Dashboard package.
   * - Hub state, node registry and coordination
     - ``fissure/Server/HiprFisr.py``,
       ``fissure/callbacks/HiprFisrCallbacks.py``.
   * - Node runtime and plugin execution
     - ``fissure/Sensor_Node/SensorNode.py``,
       ``fissure/callbacks/SensorNodeCallbacks.py``.
   * - Received Dashboard events
     - ``fissure/callbacks/DashboardCallbacks.py``.
   * - ZMQ messaging, identity and addresses
     - ``fissure/comms/FissureZMQNode.py``,
       the communications package and each runtime's
       communication initialization.
   * - Meshtastic messaging
     - ``fissure/comms/FissureMeshtasticNode.py``,
       the applicable ``*CallbacksLT.py`` modules.
   * - Managed Artifact storage and transfer
     - ``fissure/utils/artifacts.py``,
       ``fissure/comms/ArtifactTransfer.py`` and the
       runtime-specific Artifact transfer controllers.
   * - Listening Posts
     - ``fissure/ListeningPosts/`` (base, factory, manager
       and concrete source implementations).
   * - TAK / CoT
     - ``fissure/utils/tak_server.py``,
       ``tak_messages.py``, ``cot_utils.py`` and hub
       callbacks.

Operator Workspaces
===================

Dashboard slot paths below are relative to
``fissure/Dashboard/Slots/``.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Workflow
     - Slot or related implementation
   * - Tactical
     - ``TacticalTabSlots.py``, ``ListeningPostsTabSlots.py``;
       also the Tactical map UI components and relevant callbacks.
   * - SOI management
     - ``TSITabSlots/sois.py``.
   * - Survey, Detector, Capture and Inspection
     - ``TSITabSlots/survey.py``, ``detector.py``,
       ``capture.py``, ``inspection.py``.
   * - Conditioner, Features, Classifier
     - ``TSITabSlots/conditioner.py``,
       ``feature_extractor.py``, ``classifier.py``.
   * - Protocol Discovery (all five analyses)
     - ``TSITabSlots/pd_demodulation.py``,
       ``pd_bitstream_framing.py``, ``pd_packet_analysis.py``,
       ``pd_comparison.py``, ``pd_crc_analysis.py``.
   * - IQ Data
     - ``IQDataTabSlots.py``.
   * - Targets & Actions
     - ``TargetsTabSlots.py``, ``SingleActionTabSlots.py``,
       ``SequentialActionTabSlots.py``, ``FuzzingTabSlots.py``,
       ``PacketCrafterTabSlots.py``, ``ScapyTabSlots.py``.
   * - Sensor Nodes
     - ``SensorNodesTabSlots.py``,
       ``SensorNodesPluginsTabSlots.py``, ``NodeConfigureSlots.py``.
   * - Library, Archive and Dataset Builder
     - ``LibraryTabSlots.py``, ``ArchiveTabSlots.py``.
   * - Log
     - ``LogTabSlots.py``.
   * - Shared Dashboard controls
     - ``TopBarSlots.py``, ``StatusBarSlots.py``,
       ``MenuBarSlots.py``, ``DashboardSlots.py``.

Capability and Data Utilities
=============================

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Responsibility
     - Main source
   * - Plugin inventory, metadata, discovery and packages
     - ``fissure/utils/plugin.py``; package manifests and
       ``actions.py`` files in ``Plugins/``, relevant callbacks.
   * - Operation runtime interface
     - ``fissure/utils/plugins/operations.py``,
       ``SensorNode.run_plugin_operation()``.
   * - Shared signal and hardware Actions
     - ``Plugins/Base/actions.py`` and associated
       Operations, scripts, resources and versioned flow graphs.
   * - Hardware and selected-node compatibility
     - ``fissure/utils/hardware.py``,
       ``selected_node_utils.py`` and node YAML configuration.
   * - Geolocation and position
     - ``fissure/utils/geo.py``, GPS Manager in
       ``SensorNode.py`` and applicable plugins.
   * - Shared Library and database
     - ``fissure/utils/library.py``, ``db/fissure_db_dump.backup``,
       hub cache distribution callbacks.
   * - General protocol algorithms
     - ``fissure/utils/protocol_demodulation.py``,
       ``protocol_bitstream.py``, ``protocol_framing.py``,
       ``protocol_crc.py``.
   * - Packet format and identification
     - ``fissure/utils/protocol_packet_analysis.py``,
       ``protocol_packet_formats.py``,
       ``protocol_packet_signatures.py``.
   * - Scapy integration
     - ``fissure/utils/scapy_compat.py``,
       ``scapy_presets.py``.
   * - Common configuration and logging
     - ``fissure/utils/common.py``, ``YAML/logging.yaml``.

Build, Configuration and Development Resources
==============================================

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Purpose
     - Path
   * - Installation
     - ``install``, ``Installer/installer``,
       ``Installer/OS/``, ``Installer/Modes/``.
   * - Apptainer
     - ``Installer/install_apptainer.sh``,
       ``Installer/fissure_apptainer.def``,
       ``Installer/fissure-apptainer.sh``.
   * - Database and service setup
     - ``docker-compose.yml``, ``example.env``,
       ``db/``.
   * - Global/default settings
     - ``YAML/fissure_config.yaml``,
       ``YAML/User Configs/default.yaml``.
   * - Node hardware, GPS and network settings
     - ``YAML/Sensor_Node_Config/default.yaml``.
   * - Core and plugin tests
     - ``pytest.ini``, ``tests/``, individual plugin tests,
       ``fissure/utils/plugins/test_operation.py``.
   * - External client example
     - ``examples/external_component.py``.
   * - UI layout and themes
     - ``UI/`` (Designer files, icons and stylesheets).
   * - Development instructions and plans
     - ``AGENTS.md``, ``docs/ai/``, ``docs/plans/``.
   * - Public manual
     - ``docs/RTD/``.

Use the linked manual chapters and current source to understand
the dependencies, execution context and availability of these
capabilities. Avoid inferring that every script or module in the
repository has a connected operator workflow.
