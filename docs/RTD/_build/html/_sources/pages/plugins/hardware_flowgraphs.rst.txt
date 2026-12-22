===========================
Hardware and GNU Radio Code
===========================

Plugins may use configured SDRs, operating-system interfaces, external
programs, or CPU-only processing. FISSURE's plugin contracts support
these different execution models while preserving a common Action
selection and Operation lifecycle.

Hardware Selection
==================

Use the exact FISSURE hardware names in the ``ACTION_HARDWARE``
metadata, such as USRP B2x0 or RTL2832U for the applicable configured
devices. These are the type names used by node configuration, rather
than the hardware directory names used to organize flow graphs.

The framework supplies relevant hardware configuration information to
applicable workflows. Device identity, configured resource serial,
interface, and device-specific arguments should be resolved according
to the existing hardware utilities and nearby working Operations.
Use an appropriate interface selector when the hardware is accessed
through a standard OS interface, such as a Bluetooth controller or
Wi-Fi network interface. The availability of a configured interface
does not guarantee that a driver, firmware, or external decoder
is working.

Runtime Resources
=================

Action hardware compatibility and resource allocation solve different
problems.

- ``ACTION_HARDWARE`` is discoverability metadata, indicating which
  configured hardware types should make an Action available.
- ``get_resources()`` returns runtime resource descriptions.
  The Operation uses these to participate in the framework's
  local resource allocation mechanism.

Resource descriptions use type, model and serial identity. Where
runtime values determine the resource, existing Operations can set
``self.resource_args`` for the base preparation path. The runner also
calls the class's resource helper for reported information, so its
default invocation must be supported by the implementation.
Inspect existing Operations that share the physical device to maintain
compatible resource identity conventions. A plugin must not invent
a separate lock name for the same hardware solely because the
workflow has a different name.

Resource locking in
``fissure/Sensor_Node/utils/resources.py`` uses local lock files;
Operation setup allocates declared resources and teardown releases
them. These declarations are not a system-wide arbiter of every
program outside FISSURE and are only useful for resources that
participating Operations identify consistently.

GNU Radio Version and Graph Layout
==================================

FISSURE supports version-specific GNU Radio graph implementations.
Plugin-owned graphs usually follow this layout:

.. code-block:: text

   Plugins/<PluginName>/flow_graphs/
     <category>/
       maint-3.8/
         <hardware>/
           example.grc
           example.py
       maint-3.10/
         <hardware>/
           example.grc
           example.py

The Base plugin contains examples in
``iq_record_flow_graphs``, ``iq_playback_flow_graphs``,
``iq_inspection_flow_graphs``, ``conditioner_flow_graphs``,
``detection_flow_graphs`` and other detection categories. Some
graphs use more specific directory nesting such as a file format or
processing method. Match the closest current implementation rather
than assuming every graph requires the same layout.

The ``get_library_version()`` utility identifies the maintenance
version for the installed environment. An Operation resolves that
version, hardware and method to a specific generated Python file or
implementation. Keep the corresponding ``.grc`` graph source with
the generated Python where applicable. Graph availability is
hardware- and version-specific; an empty directory or a corresponding
file for another GNU Radio version does not establish compatibility.

Installer profiles contain flow-graph compilation steps using GNU Radio
Companion's compiler. For example, Ubuntu 22.04's installer compiles
plugin GRC files while excluding paths specific to maint-3.8.
Review the selected OS install profile when adding or changing flow
graphs. Deployment of a plugin package does not imply its graphs
have automatically been compiled for every possible runtime version.

Graph and External Program Lifecycle
====================================

Operations may run GNU Radio processing in-process or manage an
external generated graph or executable. The framework includes
``OperationGR`` for GNU Radio top-block integration. Many current
Operations instead implement their required graph/process lifecycle
using the base Operation contract; inspect the appropriate example
rather than imposing one wrapper on all software.

For graph selection, place implementation mapping in the Operation,
not in an expanded Action exposure module. Hardware switches must
resolve to the actual supported graph and fail clearly when not
available. For local and remote graphics the base helpers
``get_subprocess_environment()`` and
``wait_for_graphical_display()`` support the supplied presentation
context, including Xpra-backed Survey windows.

Manage external subprocess output so a filled output stream cannot
block progress. Make long waits stop-responsive and ensure the
underlying graph or external program terminates and releases its
device when the Operation stops. A subprocess exit code alone
does not confirm successful decoding or useful results.

Useful implementation references include
``Plugins/Base/operations/iq_record.py`` and
``signal_conditioning_file.py`` for version-specific graph resolution,
and the WiFi Operations for interface-based resource handling.
See :doc:`../hardware` for supported platform and hardware context.
