====================
Repository Structure
====================

This is a guide to the main directories in the FISSURE Python3 source tree.
It describes their roles rather than listing every file, dependency,
device-specific example, or generated output.

Core Python Package
===================

::

    fissure/
        Dashboard/
            Slots/
            UI_Components/
        ListeningPosts/
        Sensor_Node/
            utils/
        Server/
        callbacks/
        comms/
        utils/
            plugins/

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Directory
     - Contents
   * - ``fissure/Dashboard/``
     - Qt frontend, communications backend, workspace slots, dialogs,
       plots, and Dashboard-specific controllers.
   * - ``fissure/Server/``
     - HIPRFISR runtime, server startup, and hub Artifact transfer controller.
   * - ``fissure/Sensor_Node/``
     - Node runtime, file-transfer controller, local resources and
       node-oriented files and workflows.
   * - ``fissure/callbacks/``
     - Framework message handlers for the main runtime components,
       including separate low-throughput callbacks.
   * - ``fissure/comms/``
     - ZMQ and Meshtastic communications, addressing, certificates,
       and dedicated binary Artifact transport.
   * - ``fissure/ListeningPosts/``
     - Hub-hosted external-input integrations and management.
   * - ``fissure/utils/``
     - Common configuration, hardware, protocol processing, Library,
       Artifact, integration, and plugin utilities.
   * - ``fissure/utils/plugins/``
     - Shared Operation classes and execution helpers.

Capabilities, UI, and Resources
===============================

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Directory
     - Contents
   * - ``Plugins/``
     - Capability packages, Actions, Operations, and supporting resources.
   * - ``UI/``
     - Qt Designer UI definitions, icons, dialogs, and stylesheets.
   * - ``Installer/``
     - Installation modes, operating-system-specific instructions,
       software setup and containerization resources.
   * - ``Custom_Blocks/``
     - GNU Radio out-of-tree block resources, organized into maint-3.8
       and maint-3.10 directories.
   * - ``Flow Graph Library/``
     - Version-specific GNU Radio flow graph resources.
   * - ``Tools/``
     - Third-party and supporting tools, scripts, reference resources,
       and other utilities used or distributed with FISSURE.
   * - ``Archive/``
     - Archive datasets, playlists, and example RF data files.
   * - ``IQ Recordings/``
     - Example recordings, data formats, and a default location used by
       local IQ workflows.
   * - ``Conditioner Data/``
     - Input and Output directories associated with data conditioning.
   * - ``Classifier/``
     - Classification models and demonstration data.
   * - ``Crafted Packets/``
     - Packet example and default files.
   * - ``map_data/``
     - Map-related resources, including the demonstration map pack.

The version-specific resources in the repository should not be confused with
the supported hardware and capabilities of every individual plugin. For
example, a flow graph can exist without an Action exposing it.

Configuration and Operational Files
===================================

- ``YAML/fissure_config.yaml``: application configuration.
- ``YAML/User Configs/``: user-configuration resources, including the
  default template.
- ``YAML/Sensor_Node_Config/``: node-configuration resources.
- ``YAML/listening_posts.yaml``: saved Listening Post definitions.
- ``YAML/targets.yaml``: Target records loaded at hub startup.
- ``YAML/logging.yaml`` and ``Logs/``: logging configuration and generated
  log files.
- ``db/``: database distribution resources.
- ``certificates/``: generated communications certificate files when present.
- ``artifacts_node/``, ``artifacts_system/``, and ``artifacts/``:
  runtime managed Artifact files, indexes, and caches as described in
  :doc:`artifacts`.

Configuration, certificates, logs, cached files, and other generated outputs
can be specific to a particular installation. They should not be confused
with public, reusable source or demonstration resources.

Documentation and Development Materials
=======================================

- ``README.md``: main project overview, installation information, and links.
- ``AGENTS.md``: repository-level instructions for AI coding tools.
- ``docs/RTD/``: the Sphinx documentation source.
- ``docs/ai/``: development guidance and architectural intent.
- ``docs/plans/``: active design work and intended future behavior.
- ``docs/Icons/``, ``docs/Gallery/``, ``docs/Help/``, ``docs/Lessons/``,
  ``docs/Presentations/`` and ``docs/White_Papers/``: visual, educational,
  reference, and publication resources.
- ``tests/`` and ``examples/``: test and example resources; individual plugins
  may also include their own documentation and tests.
- ``CHANGELOG.md``: history of changes to FISSURE.

Consult the
`Python3 repository <https://github.com/ainfosec/FISSURE/tree/Python3>`_
for the current directory contents. The source code and current configuration are authoritative for implementation details.
