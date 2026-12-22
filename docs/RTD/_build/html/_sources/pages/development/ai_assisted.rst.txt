=======================
AI-Assisted Development
=======================

FISSURE's architecture allows AI coding tools to develop, inspect,
and integrate new capabilities within established interfaces.
Plugins expose capabilities as Actions and execute Operations
using shared framework services, so an assistant can often
concentrate on the capability itself.

The intended development process includes human engineering review,
testing, experimental validation and iteration. AI-generated signal
processing or protocol logic is not evidence of correct operation
simply because it compiles or produces plausible output.

.. image:: /pages/Images/ai_assisted_capability_development.png
   :alt: AI-assisted capability development, engineering validation, deployment and iteration
   :align: center
   :width: 95%

Context and Guidance
====================

The public documentation provides an organized description of what
FISSURE does, how its workspaces fit together and where functionality
is implemented. Use it as a navigation aid for human and AI-assisted
development, not as a substitute for inspecting the code.

Before changing code, open
`AGENTS.md <https://github.com/ainfosec/FISSURE/blob/Python3/AGENTS.md>`_
and search for any narrower instructions applicable to the files
being changed. Follow the repository's guidance hierarchy:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Resource
     - Purpose
   * - README
     - Understand the overall project, deployment and contribution
       scope.
   * - AGENTS.md
     - Repository-wide instructions, development practices and
       validation expectations. Look for applicable nested
       instructions as well.
   * - Read the Docs
     - Describe implemented features, operator workflows,
       architecture and integration contracts, and point to source.
   * - docs/ai/
     - Explain architectural intent, subsystem assumptions,
       non-obvious contracts and reviewed development guidance.
   * - docs/plans/
     - Describe active design decisions and intended future
       behavior; check the status of the relevant plan.
   * - Canonical examples
     - Show how a specific capability uses the framework in practice.
       Verify the examples' scope and correctness.
   * - Current source
     - Establish the actual implementation, call sites, schemas,
       data ownership and available capabilities.

Current source is authoritative for existing behavior. Active plans
may describe intentional future changes. When an example or document
does not match the implementation, identify the discrepancy;
do not fill the gap with invented functions, features or test results.

Subsystem Guidance
==================

The repository includes focused guidance:

- `docs/ai/architecture.md <https://github.com/ainfosec/FISSURE/blob/Python3/docs/ai/architecture.md>`_
  describes state ownership, system boundaries, communication paths
  and the distinction between plugin, framework and UI responsibilities.
- `docs/ai/plugins.md <https://github.com/ainfosec/FISSURE/blob/Python3/docs/ai/plugins.md>`_
  describes Action and Operation conventions, schemas, shared
  callbacks, hardware and resource handling, and reusable examples.
- `docs/ai/protocol-discovery.md <https://github.com/ainfosec/FISSURE/blob/Python3/docs/ai/protocol-discovery.md>`_
  covers recovered signal evidence, framing, packet definitions,
  confidence and subsystem-specific implementation practices.
- `docs/plans/README.md <https://github.com/ainfosec/FISSURE/blob/Python3/docs/plans/README.md>`_
  identifies active plans, including execution context and Artifact
  provenance. A future-state design is not proof that the complete
  behavior is already implemented.

Read multiple related resources for a change that crosses subsystem
boundaries. Use the implementation locator in
:doc:`../reference/source_index` to narrow the files to examine.
Selection of one example should not replace reviewing the base
class and actual runner responsible for its behavior.

Give the Assistant a Bounded Task
=================================

A useful development request describes the capability and the
environment in which it must operate. For example, specify:

- The user workflow, desired input and output, and whether this
  is a new plugin or an extension of an existing package.
- The Action's execution context: local or remote Sensor Node,
  selected hardware, software-only input or hub-hosted service.
- The actual operating systems, GNU Radio versions, tools and
  sample data that are available for validation.
- The expected results: status, Detections, SOIs, Targets,
  Findings, managed Artifacts or other supported records.
- Resource ownership, completion and expected Stop behavior.
- Acceptance criteria, including which tests need real
  hardware or a distributed environment.

The assistant should inspect the relevant Action definitions,
Operation implementation, compatibility declarations, existing
result callbacks, consumer workflow and any referenced dependencies
before proposing changes.

For a new capability, reuse the existing framework interfaces
and place reusable plugin-specific implementation in the plugin's
Operations or helper modules. Use a new core service only where
the entire framework genuinely lacks a necessary common behavior.
Do not invent extra Actions or an independent execution system
merely to demonstrate a feature.

Validate the Implementation
===========================

A useful AI-assisted iteration generally proceeds through source
analysis, a scoped implementation, offline tests, framework
integration and the applicable hardware experiments.

Check not just whether a capability reports success, but whether
its output reaches the intended consumer with correct identity,
units, data representation and provenance. Exercise cancellation,
empty inputs, unavailable resources and recovery where appropriate.

Retain original evidence and meaningful diagnostics to distinguish
a decoder's observation from a derived hypothesis. Confirm assumptions
about signal type, sample rate, bit order, packet format, hardware
addressing and dependencies against the actual data or environment.

Use :doc:`validation` for the verification checklist. If remote
hardware, real data, GUI or database access was unavailable, state
what was not validated and provide a bounded test plan for the
maintainer. Do not claim that AI output or a simulated result is
a successful live RF experiment.

Maintaining Knowledge
=====================

This documentation records current implementation and workflow
knowledge in a form that is easy to search and reference. Keep
the specialized AI guidance focused on facts and conventions
that are difficult to infer from source alone. Keep plans focused
on intended behavior.

When development discovers a recurring, generalizable issue,
report the lesson and its evidence for human review. Once
accepted, place it in the narrowest applicable guidance file,
rather than accumulating every experiment or bug fix in AGENTS.md.

Do not send deployment credentials, private code, restricted data,
sensitive recordings or operational information to an AI service
without the appropriate authorization.
