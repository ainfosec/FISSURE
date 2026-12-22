=======
Fuzzing
=======

Fuzzing provides a structured interface for varying message field values
during controlled robustness and protocol-behavior testing. It combines
Library packet-field reference information with a compatible Fuzzing Action
on a selected Sensor Node. Use this capability only with systems that
you own or are authorized to test.

.. SCREENSHOT TODO: Fuzzing with a benign test packet layout, field
   representations and available Action, without live target identifiers.

Fuzzing Configuration
=====================

The protocol and packet-type selectors use Library reference definitions
to display fields, bit lengths, and default values. Field values may be
displayed in binary or hexadecimal. Restore defaults and the
representation controls support preparing a consistent baseline packet
for comparison.

The field table supports selecting fields for variation and describing
their range and variation method. The UI supports Random and Sequential
variation, numeric range validation and a seed setting. The configured
plan also includes an interval. The selected fields and packet alignment
must be meaningful for the test definition; the UI does not determine
automatically which fields are semantically valid. A compatible Action
determines how to apply the plan and how test messages are produced.

Hardware selection and Action discovery use the capabilities exposed by
the selected Sensor Node. **Customize** retrieves the applicable Action
schema. Use the execution area to monitor status and stop the current
operation.

The interface does not by itself provide automated vulnerability
identification or verify a system's response. Record independent
observations and compare them with the intended test conditions to
evaluate robustness.

Fuzzing Implementation
======================

``fissure/Dashboard/Slots/FuzzingTabSlots.py`` manages Library-driven
field configuration, validation, Action discovery, schema rendering,
test-plan construction and execution tracking. The result of plan
collection is passed to the selected plugin Action together with
hardware and parameter context. The actual test implementation is a
plugin responsibility; the Dashboard tracks the operation ID and its
lifecycle rather than inferring results from node-wide status.
