=============================
Plugins, Actions & Operations
=============================

FISSURE's extensibility is centered on plugins. A plugin packages related
capabilities, their execution implementations, and the supporting files
they require. A plugin can expose multiple Actions, and Actions can launch
one or more Operations. The Action interface allows the framework to
discover and configure capabilities without building a separate graphical
interface for each new implementation.

.. figure:: Images/actions_operations_automation.png
   :alt: FISSURE diagram contrasting a focused Action and coordinated
         execution of multiple Operations.
   :align: center
   :width: 90%

   A focused Action can launch an Operation, while an Action can also
   coordinate more complex workflows through several Operations.

A capability can be reused from different Dashboard workspaces, supported
external interfaces, or node-owned automation when its metadata and
execution context allow it. Operations run on Sensor Nodes, use the
framework's lifecycle and shared data services, and may interact with
hardware, external tools, local files or other authorized data sources.

These pages explain how the plugin system is implemented and how to
develop a plugin that integrates with it. The examples are intended for
understanding the framework, not a substitute for validating the actual
hardware or software dependencies on the executing node.

See :doc:`architecture/execution` for the system-wide execution
architecture and :doc:`user_guide/sensor_nodes/plugins` for operator
plugin management. The repository's
`plugin development guidance <https://github.com/ainfosec/FISSURE/blob/Python3/docs/ai/plugins.md>`_
contains additional implementation conventions and validated lessons.

.. toctree::
   :maxdepth: 2

   plugins/package_structure
   plugins/actions
   plugins/operations
   plugins/framework_results
   plugins/hardware_flowgraphs
   plugins/deployment
   plugins/examples
   plugins/catalog
