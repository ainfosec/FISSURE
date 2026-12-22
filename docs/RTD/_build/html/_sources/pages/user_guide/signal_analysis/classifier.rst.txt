==========
Classifier
==========

Classifier supports investigating likely classes of RF signals by
comparing known frequency information against the Library and running
plugin-provided classification models on extracted features. It combines
these sources of candidate information for review; neither a Library
frequency overlap nor a model prediction on its own establishes identity.

.. SCREENSHOT TODO: Classifier with feature inputs, Library Match, model
   Action parameters, candidate results and a selected classification.

Classifier Inputs
=================

Select an SOI when the classification belongs to an existing investigation.
The input source can be **None**, **Artifact**, or **Local File**.
For model-based classification, select managed Feature Analysis evidence
or a local feature results JSON file (such as ``tsi_features.json`` from
the Base feature extraction Operation). The **View Inputs** control
provides information about the selected input.

For multiple input rows, choose **Combine Results** to consolidate
candidate support or **Per Input** to inspect individual predictions.
A group of input files need not represent a single signal, so combined
results should be interpreted only with suitable evidence context.

Library Match
=============

Library Match requests candidates from HIPRFISR using frequency evidence.
A known frequency is required and the result represents a match against
Library frequency ranges. Options include allowing multiple candidates and
limiting the number returned. Matching on bandwidth, duration, modulation
and partial matching is not supported by the current matcher.
Library Match is unavailable in multi-input Per Input mode where
independent RF metadata is insufficient to make the match.

Use the candidates as a starting point for further analysis, not
as confirmation that a particular protocol or emitter was identified.

Model Classification
====================

Enable the model classification section and use **Query Actions** with
an available Sensor Node. Select a classification Action and **Customize**
its parameters. The required numerical features and the installed model
determine whether an input is eligible for classification.

The Base plugin includes an example Decision Tree classification Action.
Its Operation reads the Feature Analysis results, loads packaged model
definitions and models, checks the feature requirements, and predicts a
class for eligible input rows. The report distinguishes model candidates
and support across predictions. Model agreement is not a calibrated
probability of the signal belonging to a class. Training data,
feature compatibility, conditions of data collection, and validity
of the model all affect interpretation.

The execution destination can be **Artifact** or **Local Results**
as applicable to the selected node and source. Remote execution
requires evidence that the node can access through the managed workflow.

Review and Save Classification
==============================

The results area presents candidates with their source, support and
evidence. Use the details control to review the basis of the candidates
and export the results as JSON if needed. When a classification Artifact
is produced, its download/open control provides access to the managed
report.

Choose the primary classification to record, and use **Save to SOI** to
update the associated SOI or create investigation records where supported
by the result mode. The SOI summary can retain classification candidate
data, the analyst-selected label, associated feature/classification
Artifacts, and analysis history. This preserves the evidence behind
the classification rather than replacing it with a name alone.

Classifier Implementation
=========================

``fissure/Dashboard/Slots/TSITabSlots/classifier.py`` manages input
selection, evidence, result modes, the HIPRFISR Library Match request,
model Action discovery and execution, report display, and saving
classification to an SOI. The Base example is implemented in
``Plugins/Base/operations/classify_features_dt.py``, with
``classify_features_dt`` in ``Plugins/Base/actions.py`` dispatching it.
The example writes ``classification_report.json`` with predictions and
diagnostics. Classification is a model execution interface; the Dashboard
does not require the model to be implemented in its own UI code.
