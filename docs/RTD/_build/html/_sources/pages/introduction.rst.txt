============
Introduction
============

What is FISSURE?
================

FISSURE (Frequency Independent SDR-based Signal Understanding and Reverse
Engineering) is an open-source RF and cyber framework that connects signal
analysis, situational awareness, hardware-facing capabilities, and distributed
execution. It provides shared infrastructure for working with RF signals,
devices, sensors, tools, and associated data rather than treating each capability
as an isolated application.

FISSURE can operate as a standalone workstation or coordinate a network of
Sensor Nodes through a central hub. Software-defined radios, protocol-specific
hardware, GNU Radio, and other software tools provide capabilities that FISSURE
can integrate into its user interface and execution workflows.

Capabilities
============

FISSURE's capabilities can be understood through five complementary areas:

**Signal Analysis**
   Survey the RF environment, detect and capture signals, inspect IQ data,
   condition samples, extract features, classify signals, and investigate
   unknown protocols. Signals of Interest (SOIs) organize signal information
   and associated evidence across analytical workflows.

**Situational Awareness**
   Observe Sensor Nodes, Detections, SOIs, and Targets on the Tactical
   Dashboard. Combine supported sources of information, reported or estimated
   locations, and tracking information. Share supported operational information
   with external systems through TAK integration.

**Cyber Experimentation**
   Maintain information about Targets, investigate wireless protocols, construct
   and analyze messages, and configure repeatable experiments and test workflows
   using supported hardware and software.

**Distributed Infrastructure**
   Coordinate local and remote Sensor Nodes, manage hardware configuration,
   execute Actions, monitor node activity, and transfer managed outputs. A hub
   connects distributed execution and information management with the Dashboard
   and external integrations.

**Capability Development**
   Extend FISSURE with plugins containing Actions, Operations, and supporting
   resources. Reuse framework services for execution, automation, hardware
   interaction, and result reporting. Develop and validate capabilities using
   conventional engineering methods and AI-assisted workflows.

Dashboard Workspaces
====================

The Dashboard provides six main workspaces that share framework services and
information.

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Workspace
     - Purpose
   * - Tactical
     - Monitor Sensor Nodes, observations, Targets, maps, and ecosystem activity.
   * - Signal Analysis
     - Investigate RF signals through SOI-centered analysis, from discovery and
       collection to signal and protocol characterization.
   * - Targets & Actions
     - Manage Targets, configure and execute Actions, and work with associated
       experimental workflows and Listening Posts.
   * - Sensor Nodes
     - Manage node activity, Autorun configurations, files, and plugins.
   * - Library
     - Explore reusable signal and protocol information, gallery content, packet
       definitions, and archived data workflows.
   * - Log
     - Review log information, maintain session notes, and export records.

.. SCREENSHOT TODO: Current full Dashboard view showing the six main workspaces,
   preferably Tactical with the map and representative non-sensitive records visible.

The :doc:`operation` explains the individual workspaces. Refer to
:doc:`components` for the system components and shared information model.

Who Uses FISSURE?
=================

FISSURE is designed for researchers, engineers, educators, students, security
practitioners, and developers who need a reusable environment for RF and cyber
experimentation.

- Researchers and engineers can integrate and evaluate RF techniques, sensors,
  processing algorithms, and software tools.
- Security practitioners can investigate wireless systems in authorized test
  environments and organize supporting data and results.
- Educators and students can explore signal processing, reverse engineering,
  and wireless security using a common framework and existing examples.
- Developers can contribute reusable capabilities through the plugin architecture
  and extend framework services when necessary.

Deployment and Extensibility
============================

The framework separates the user interface and coordination services from
hardware-facing execution. FISSURE can be configured for a local workstation,
distributed Sensor Nodes, or a headless hub. Support for individual hardware
devices and capabilities depends on the operating system, drivers, installed
plugins, and other software dependencies.

FISSURE is the open-source software foundation for Fracture, a deployable RF
system from Assured Information Security (AIS). Fracture combines FISSURE with
hardware, networking, and application-specific integrations.

Project History
===============

FISSURE originated at AIS in 2014 and was released publicly in August 2022.

FISSURE is licensed under GPL-3.0. See :doc:`reference` for publications,
community resources, and licensing information.
