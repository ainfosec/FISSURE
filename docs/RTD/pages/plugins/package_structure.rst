=================
Plugin Packaging
=================

A plugin is an independently organized capability package that resides in
the FISSURE repository's ``Plugins/`` directory. HIPRFISR can hold the
package for distribution, while the executing Sensor Node must have
the code and applicable dependencies installed.

Plugin Directory Structure
==========================

A typical package has the following organization. Not every plugin
needs every optional directory.

.. code-block:: text

   Plugins/
     Example Plugin/
       actions.py
       plugin.yaml
       setup.py
       README.md
       operations/
         example_action.py
       scripts/
       resources/
       flow_graphs/

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Item
     - Role
   * - ``actions.py``
     - Exposed async Action functions, metadata, schemas and delegation.
   * - ``plugin.yaml``
     - Package identity, version, description and optional lifecycle
       metadata.
   * - ``setup.py``
     - External node-side setup check/install/cleanup hook, when provided.
   * - ``operations/``
     - Framework-executable Operation scripts, each exposing the
       supported entry class ``OperationMain``.
   * - ``scripts/``
     - Plugin-owned helpers, executable support programs and reusable
       implementation modules.
   * - ``resources/``
     - Passive package data: models, lookup tables, templates, and
       other supporting resources.
   * - ``flow_graphs/``
     - Plugin-specific GNU Radio graphs and generated Python.
   * - ``README.md``
     - Capability-specific requirements, limitations and usage information
       where supplied.

The runtime imports the plugin from its deployed directory. Locate
support files relative to that directory, not an incidental working
directory, a developer's home directory, or the Dashboard's filesystem.

A plugin can contain ordinary non-Action helper code, but it should
reside in the applicable Operation or support module, not appear as a
public async helper in ``actions.py``. Keep dependencies and required
external resource assumptions explicit so package deployment is
reproducible.

Package Identity
================

Keep the directory name, manifest name and the ``PLUGIN_NAME``
value in ``actions.py`` consistent. The Action function name is a
separate identifier within the package. These identifiers appear in
saved playlists, recommendations and operation execution requests.
Changing a package or Action name can affect those references.

An example manifest for a hardware-independent demonstration package:

.. code-block:: yaml

   name: Example Plugin
   version: "1.0.0"
   description: Demonstrates a simple FISSURE Operation.

Optional fields include:

- ``required_plugins``: list of plugin names that must be present for
  dependent package behavior.
- ``cleanup``: opt-in indication that safe plugin-owned external
  cleanup is implemented.

The framework reads lightweight metadata from ``plugin.yaml``
and detects the presence of ``setup.py``. Keep version strings accurate
so the operator can compare Hub and Node packages. The versions
are inventory metadata, not a proof of API compatibility or a
version-range dependency solver.

Plugin Example Locations
========================

The Base package illustrates common hardware and software integration
patterns. Dummy exercises shared framework data types. Mission-01
illustrates Action delegation and explicit package dependencies.
See :doc:`catalog` for the included plugin overview and
:doc:`examples` to follow the Action-to-Operation contract.
