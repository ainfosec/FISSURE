=======================
Contributing to FISSURE
=======================

FISSURE welcomes contributions ranging from RF and protocol-specific
capabilities to improved analysis, documentation, testing, hardware
support, platform compatibility and integration with external systems.

Choose the Extension Point
==========================

Begin with the intended operator or developer workflow rather than a
specific implementation language, radio or class.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - If the contribution adds...
     - Start with...
   * - A radio/protocol capability, local calculation on the node,
       tool integration, or automated workflow
     - The :doc:`../plugins` package, Action and Operation interfaces.
   * - A new presentation, plot, selection or local analytical tool
     - Dashboard slots and UI components, with reusable
       analysis algorithms kept in Qt-independent utilities.
   * - Shared Target, SOI, Detection or other operational behavior
     - The authoritative framework state and message path in
       :doc:`../components`.
   * - A new source of externally supplied information
     - The Listening Post architecture for hub-hosted inputs,
       or a Sensor Node plugin when the input belongs to a node.
   * - A hardware family
     - Hardware discovery/configuration, compatible Action metadata
       and the relevant plugin's actual driver/processing code.
   * - A protocol reference or declarative packet format
     - The shared Library, definition validators and evidence
       workflow, rather than an independent runtime catalog.
   * - An external graphical tool
     - The curated tool launcher or a plugin GUI Operation with the
       applicable local and remote presentation behavior.
   * - A system dependency, driver or platform setup improvement
     - The OS-specific installer lists, role selections and
       deployment scripts.

Prefer a focused plugin contribution when practical. A new plugin
usually needs no Dashboard feature-specific page or change to
HIPRFISR. The existing schema-driven controls, node execution and
result interfaces make many new capabilities available directly.

Contributor Workflow
====================

1. Fork or clone the repository's ``Python3`` branch in a user-owned
   development directory and install the relevant runtime.
2. Read `AGENTS.md <https://github.com/ainfosec/FISSURE/blob/Python3/AGENTS.md>`_,
   the appropriate guidance and active plan, and the working code.
3. Identify the owner of the behavior, parameter data and resulting
   records. Review representative examples from the same capability
   area.
4. Create a focused feature branch and implement the smallest
   appropriate change.
5. Validate the affected workflow, including error and cleanup paths.
6. Update the relevant documentation, tests and change log so another
   developer can reproduce and understand the contribution.
7. Open a pull request with a description of the intended behavior,
   dependencies, relevant screenshots or results, and validation scope.

For example, from a checkout of your fork:

.. code-block:: bash

   git switch Python3
   git switch -c feature/my-capability
   git status

Inspect the diff before staging the intended files. Commit only
what belongs to the contribution and push the branch to your fork.
Do not include local configuration containing private addresses
or secrets, generated certificates, experimental recordings or
unrelated build outputs.

The guide in :doc:`validation` describes how to distinguish code
checks, controlled integration tests and hardware verification.

Working With the Maintainers
============================

Use the GitHub
`Discussions <https://github.com/ainfosec/FISSURE/discussions>`_
area or project community for early design questions. File a
`GitHub issue <https://github.com/ainfosec/FISSURE/issues>`_
for a reproducible defect or focused proposal. Larger architectural
changes are easier to evaluate if accompanied by a short plan
explaining the proposed responsibility boundaries, data model and
expected workflows.

Maintain compatibility with local and remote Sensor Nodes where
appropriate. Avoid an unrelated migration simply because a nearby
implementation could also be improved. For an established plugin,
consider compatibility with saved playlists, existing Action
identifiers, deployment and current user-facing parameters.
