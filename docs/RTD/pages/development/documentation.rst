=====================
Writing Documentation
=====================

The public FISSURE manual is built with Sphinx and hosted on
Read the Docs. Its source is in ``docs/RTD/``.
Documentation should help users operate the framework and help
developers locate and reason about the current implementation.

Documentation Organisation
==========================

``docs/RTD/index.rst`` defines the documentation landing page
and top-level navigation. Individual chapters under
``docs/RTD/pages/`` use reStructuredText. Related topics are
grouped in directories with their parent page's ``toctree``.

Describe the implemented capability, its role in FISSURE,
inputs, controls, operational context, outputs, important
limitations and relevant source. Use a reference to an existing
chapter instead of repeating the full description elsewhere.

Place detailed architectural intent and reviewed development
guidance in ``docs/ai/`` when appropriate. Use ``docs/plans/``
for future-state designs. The README should give a concise
project overview and link to the relevant manual sections.

Building Locally
================

From the repository root, create an isolated Python environment
for documentation work if Sphinx is not already available:

.. code-block:: bash

   python3 -m venv .venv-docs
   source .venv-docs/bin/activate
   python -m pip install -r docs/RTD/requirements.txt
   python -m sphinx -b html docs/RTD docs/RTD/_build/html

Open ``docs/RTD/_build/html/index.html`` in a browser. For
a development build with strict diagnostics, use
``-W --keep-going`` when supported by the installed Sphinx
version. The documentation environment does not need to
install all radio or framework runtime dependencies to build
the narrative reStructuredText pages.

The Sphinx project configuration is in ``docs/RTD/conf.py``,
and the theme requirement is in ``docs/RTD/requirements.txt``.
Use :doc:`../installation` rather than this documentation
environment for running the actual Dashboard and Sensor Nodes.

Links and Illustrations
=======================

Use Sphinx's document references for related internal pages
and descriptive external links to projects or repository
resources. Include new pages in the appropriate toctree.
Verify document names and heading anchors after restructuring.

Manual graphics are stored under ``docs/RTD/pages/Images/``.
Screenshots should show a recognizable workflow, controls and
a meaningful representative result, not just an empty tab.
Crop to the relevant part of the interface where appropriate
and use useful alternative text.

Use diagrams for relationships and data paths; use screenshots
to demonstrate actual interface behavior. Avoid displaying
private node addresses, secret keys, restricted data or
unapproved experimental recordings.

When a needed visual is not yet available, record a
``SCREENSHOT TODO`` or ``DIAGRAM TODO`` in an RST
comment next to the relevant content. It can be filled later
without appearing as broken imagery in the rendered manual.

Review and Publishing
=====================

Build the HTML with the current source, then inspect navigation,
display, internal links and warnings. Check the instructions
against the implementation, with particular attention to
exact source paths, visible controls, supported platform
conditions, data ownership and actual dependencies.

Keep source and images under version control; generated
``_build/`` output is a local build product. When ready,
include the documentation in a reviewed GitHub commit or
pull request on the intended branch. The hosted Read the Docs
site builds from its configured repository/version; verify the
published result after the update.

Do not present a planned capability as implemented, an
untested configuration as supported, or a screenshot as
proof of all underlying runtime behavior.
