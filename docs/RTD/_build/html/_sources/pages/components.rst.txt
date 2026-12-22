======================
Framework Architecture
======================

FISSURE is a distributed RF and cyber framework built around three primary
runtime components: the Dashboard, HIPRFISR, and Sensor Nodes. These components
separate human interaction, system coordination, and hardware-facing execution.
They can run together on one computer or across networked systems.

FISSURE provides common services for discovering capabilities, configuring
execution, managing observations and evidence, moving data, and sharing
operational information. Plugins extend the framework by packaging Actions,
Operations, and supporting resources.

.. figure:: /pages/Images/distributed_architecture.png
   :alt: Conceptual FISSURE architecture showing clients, a hub, processing, data, and distributed Sensor Nodes.
   :align: center
   :width: 100%

   Conceptual relationships between clients, the hub, processing, information,
   and Sensor Nodes. Processing may take place in the Dashboard, on a Sensor
   Node, or through integrated tools. Not all information is persisted, and
   TAK clients connect through the TAK integration.

How the Framework Fits Together
===============================

The Dashboard presents the operator's view of the system. HIPRFISR is the
central coordinator and maintains the authoritative shared runtime records.
Sensor Nodes execute hardware-facing and other deployed capabilities, including
plugin Operations, and report results through framework messaging.

The system has separate paths for control traffic, heartbeat/state information,
and managed Artifact file transfers. The Dashboard can operate without TAK.
HIPRFISR can also operate without an attached Dashboard in headless
configurations.

The framework distinguishes SOIs, which organize signal investigations, from
Targets, which organize context about entities of interest. Related observations
and analysis can be associated with these records rather than being confined to
the tool that produced them.

Architecture Guide
==================

.. toctree::
   :maxdepth: 2

   architecture/system_components
   architecture/communications
   architecture/information_model
   architecture/execution
   architecture/artifacts
   architecture/library_database
   architecture/repository_structure

For development conventions and architectural intent, refer to the
`architecture guidance <https://github.com/ainfosec/FISSURE/blob/Python3/docs/ai/architecture.md>`_
and inspect the current implementation.
