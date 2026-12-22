==================================
Testing and Engineering Validation
==================================

Testing FISSURE involves several distinct layers. A software-only
result can demonstrate an algorithm or interface contract without
demonstrating any actual radio behavior. A receiver producing output
does not necessarily establish that the output represents the intended
signal or that it reaches all intended consumers.

Available Tests and Examples
============================

The repository uses ``pytest.ini`` to configure the
``tests/`` directory for the core test suite. Examples include
``tests/utils/test_artifacts.py`` and
``tests/utils/test_log_file_path.py`` for Artifact and log-path
behavior.

Plugin tests are often stored in the plugin package's own
``tests/`` directory, independent of the top-level pytest
collection. Examples include AIS, Drone Remote ID, HD-Radio,
APRS, Audio Transcription and RadarAnalysis. Review the
specific test's imports, fixtures, external-tool and hardware
requirements before running it. Some tests use synthetic
data, mocked frameworks or mocked hardware interfaces.

In an installed development environment with pytest available:

.. code-block:: bash

   # From the FISSURE repository root:
   python3 -m pytest tests

   # Example: collect a specific package's tests explicitly.
   python3 -m pytest "Plugins/HD-Radio/tests"

Tests may require the dependencies of the actual FISSURE
runtime and the selected plugin. Do not equate successful
collection with successful execution.

Several Operations include a standalone test entry point
using ``fissure/utils/plugins/test_operation.py``. This
helper inspects Operation arguments, resources and interfaces,
then constructs the Operation and exercises its setup/run/stop/
teardown path. It does not reproduce the Sensor Node's
complete lifecycle, callbacks, resource registry or hub
transport. Review the helper and its Python requirements;
its ``run_test()`` wrapper currently uses ``asyncio.Runner``,
which requires Python 3.11 or later.

Validation Levels
=================

.. list-table::
   :header-rows: 1
   :widths: 23 77

   * - Scope
     - Evidence
   * - Static
     - Imports and interfaces reviewed; changed files parse;
       Action schemas, operation arguments, paths and references
       match the actual implementation.
   * - Controlled software
     - Unit/regression tests with known inputs or mocks; output,
       accuracy, failure handling and runtime cleanup asserted.
   * - Framework integration
     - A real intended Dashboard or headless workflow launches,
       reports, stops and delivers results through established
       framework services.
   * - Distributed integration
     - The equivalent local/remote workflow works with the
       appropriate hardware and data on the intended node;
       result identity, transfers and reconnection verified.
   * - Hardware/field or lab
     - Actual supported devices, driver versions, controlled
       signals and experimental procedure used. Compare measured
       behavior against known reference or expected outcomes.

The appropriate combination depends on the change. A local
stylesheet change does not need RF testing; a new SDR receiver
does require testing of the real receiving path before claiming
hardware compatibility.

Operation and Resource Checks
=============================

For Actions and Operations, verify the following where applicable:

- Package discovery and setup, Action filtering and schema rendering
  for the intended node and hardware.
- Parameter conversion, units, device selection, valid bounds
  and handling of invalid inputs.
- Successful start, expected output, natural completion,
  manual stop and error cleanup.
- Independent concurrent Operations when supported, including
  correct resource conflict handling and per-operation state.
- No left-over graph, subprocess, device reservation, file
  handle or registry entry when the task finishes.
- For remote GUI capabilities, the intended Xpra display
  and cleanup of the remote presentation session.
- For unattended work, the behavior if the Dashboard
  disconnects or the node is operated without a Dashboard.

Follow the actual Operation runner and callback contracts,
not only the standalone helper. Keep experimental radio tests
in an authorized, controlled environment and select an appropriate
non-radiating, isolated or otherwise authorized setup.

Evidence and Result Checks
==========================

Where the change produces or processes data, verify the
output rather than only the absence of an exception.

**RF/analytical results:** Use known signal properties,
capture metadata and appropriate validation evidence.
Check sample and bit order, units, timestamps, uncertainty,
false matches and invalid/missing data. Negative fixtures
are as important as examples that match.

**Operational records:** Confirm the correct SOI, Target,
Detection, node or Operation identity, placement in the
intended view, and record update behavior.

**Artifacts:** Confirm the file exists at its owner, that
the associated manifest is delivered, that the metadata
represents the actual contents and that the intended
consumer can download/open it. Verify applicable size,
checksum and multi-file behavior.

**External integrations:** A sent message is not necessarily
received and interpreted correctly. Check the intended TAK
client, external viewer or service, including access to
any advertised data or stream URL.

**Deployment:** Install on the specified environment,
confirm dependency and driver compatibility, start the
actual role and execute the representative workflow.
Installer verification alone is not end-to-end verification.

Reporting Results
=================

Save a brief reproducible test description with the change:
source revision, OS, dependencies, plugin/Action, node role,
hardware when used, input fixture, expected behavior,
observed behavior and important diagnostics. State what
passed, what failed and what was not exercised.

Use the actual test and experiment evidence to support claims
in documentation or development announcements. Record
repeatable regression tests for defects when practical.
Preserve human review of results and separate a proposed
engineering improvement from an asserted verified capability.
