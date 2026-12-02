from PyQt5 import QtCore, QtWidgets
import fissure.utils
from fissure.Dashboard.UI_Components.Qt5 import DownloadMapPackDialog
import shutil
import pathlib
import datetime
import qasync
import subprocess
import os
import asyncio
import html
import time
import uuid


def _replot_tactical_nodes_on_map(dashboard):
    """Re-add current Tactical nodes after a map-pack reload."""
    tactical_nodes = getattr(dashboard, "tactical_nodes", {})

    if not isinstance(tactical_nodes, dict):
        return

    for uid, node_record in tactical_nodes.items():
        if not isinstance(node_record, dict):
            continue

        lat = node_record.get("lat")
        lon = node_record.get("lon")

        if lat is None or lon is None:
            continue

        status = str(node_record.get("status") or "").strip()
        active = status.lower() not in (
            "",
            "idle",
            "stopped",
            "error",  # Keep failed nodes passive on map reload.
            "unknown",
            "disconnected",
        )

        dashboard.tactical_map.add_node(
            node_id=uid,
            lat=lat,
            lon=lon,
            label=node_record.get("callsign") or uid,
            active=active,
            status=status,
        )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalRefreshMapPacks(dashboard: QtCore.QObject):
    """
    Refreshes the combobox of map pack names from the map data folder.
    """
    combo = dashboard.ui.comboBox_tactical_map_pack

    # Preserve current selection
    current_map = combo.currentText()

    combo.blockSignals(True)
    combo.clear()

    map_names = dashboard.tactical_map.refresh_available_maps()
    combo.addItems(map_names)

    # Restore selection if possible
    if current_map in map_names:
        combo.setCurrentText(current_map)
    elif map_names:
        combo.setCurrentIndex(0)

    combo.blockSignals(False)

    if combo.currentText():
        try:
            dashboard.tactical_map.load_map(
                str(combo.currentText()),
                preferred_zoom=None,
                fit=False,
            )
            _replot_tactical_nodes_on_map(dashboard)
        except Exception as e:
            dashboard.logger.error(
                f"[Tactical] Failed to load map pack '{combo.currentText()}': {e}"
            )


def initialize_tactical_map_zoom_slider(dashboard: QtCore.QObject):
    slider = dashboard.ui.horizontalSlider_tactical_map_zoom
    slider.blockSignals(True)
    slider.setMinimum(0)
    slider.setMaximum(0)
    slider.setSingleStep(1)
    slider.setPageStep(1)
    slider.setTracking(False)
    slider.setTickInterval(1)
    slider.setTickPosition(QtWidgets.QSlider.TicksBelow)
    slider.setEnabled(False)
    slider.blockSignals(False)

    dashboard.tactical_map.set_zoom_changed_callback(
        lambda zoom, zooms: _sync_tactical_map_zoom_slider(
            dashboard,
            zoom,
            zooms,
        )
    )

    _sync_tactical_map_zoom_slider(
        dashboard,
        dashboard.tactical_map.map_zoom,
        dashboard.tactical_map.map_available_zooms,
    )


def _sync_tactical_map_zoom_slider(dashboard, zoom, zooms):
    slider = dashboard.ui.horizontalSlider_tactical_map_zoom
    zooms = sorted(int(value) for value in (zooms or []))

    slider.blockSignals(True)

    if not zooms or zoom not in zooms:
        slider.setMinimum(0)
        slider.setMaximum(0)
        slider.setValue(0)
        slider.setEnabled(False)
        slider.setToolTip("Map zoom unavailable")
        slider.blockSignals(False)
        return

    index = zooms.index(int(zoom))
    slider.setMinimum(0)
    slider.setMaximum(len(zooms) - 1)
    slider.setValue(index)
    slider.setEnabled(len(zooms) > 1)
    slider.setToolTip(f"Map zoom level: {zoom}")
    slider.blockSignals(False)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalMapZoomChanged(dashboard: QtCore.QObject):
    zooms = sorted(dashboard.tactical_map.map_available_zooms)
    if not zooms:
        return

    index = dashboard.ui.horizontalSlider_tactical_map_zoom.value()
    index = max(0, min(index, len(zooms) - 1))
    zoom = zooms[index]

    if zoom == dashboard.tactical_map.map_zoom:
        return

    center_lat, center_lon = dashboard.tactical_map.current_view_center_latlon()
    dashboard.tactical_map.load_zoom(
        zoom,
        center_lat=center_lat,
        center_lon=center_lon,
        fit=False,
    )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalMapPackChanged(dashboard: QtCore.QObject):
    """
    Loads the selected map pack into the Tactical map.
    Clears the map view if no map pack is selected.
    """
    combo = dashboard.ui.comboBox_tactical_map_pack
    map_name = combo.currentText()

    if not map_name:
        dashboard.tactical_map.scene.clear()
        dashboard.tactical_map.scene.setSceneRect(0, 0, 0, 0)
        dashboard.logger.info(
            "[Tactical] No map pack selected. Cleared tactical map."
        )
        return

    try:
        dashboard.tactical_map.load_map(
            map_name,
            preferred_zoom=None,
            fit=False,
        )
        _replot_tactical_nodes_on_map(dashboard)
        dashboard.logger.info(
            f"[Tactical] Loaded map pack: {map_name}"
        )
    except Exception as e:
        dashboard.logger.error(
            f"[Tactical] Failed to load map pack '{map_name}': {e}"
        )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalDownloadMapPack(dashboard: QtCore.QObject):
    """
    Opens the Download Map Pack dialog.
    """
    download_map_pack_dlg = DownloadMapPackDialog(parent=dashboard)

    if download_map_pack_dlg.exec_() == QtWidgets.QDialog.Accepted:
        _slotTacticalRefreshMapPacks(dashboard)
        dashboard.ui.comboBox_tactical_map_pack.setCurrentText(
            download_map_pack_dlg.map_pack_name
        )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalDeleteMapPack(dashboard: QtCore.QObject):
    """
    Deletes the selected map pack folder from FISSURE/map_data.
    """
    combo = dashboard.ui.comboBox_tactical_map_pack
    map_name = combo.currentText()

    if not map_name:
        QtWidgets.QMessageBox.warning(
            dashboard,
            "No Map Pack Selected",
            "Select a map pack to delete."
        )
        return

    map_pack_dir = pathlib.Path(fissure.utils.FISSURE_ROOT) / "map_data" / map_name

    answer = QtWidgets.QMessageBox.question(
        dashboard,
        "Delete Map Pack",
        f"Delete map pack '{map_name}'?\n\nThis cannot be undone.",
        QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
        QtWidgets.QMessageBox.No,
    )

    if answer != QtWidgets.QMessageBox.Yes:
        return

    try:
        shutil.rmtree(map_pack_dir)
        dashboard.logger.info(f"[Tactical] Deleted map pack: {map_name}")
    except Exception as e:
        QtWidgets.QMessageBox.critical(
            dashboard,
            "Delete Failed",
            f"Failed to delete map pack:\n{e}"
        )
        return

    # Refresh (this will trigger load via combobox signal)
    _slotTacticalRefreshMapPacks(dashboard)

    # If nothing remains, manually clear
    if combo.count() == 0:
        dashboard.tactical_map.scene.clear()
        dashboard.tactical_map.scene.setSceneRect(0, 0, 0, 0)
        dashboard.logger.info("[Tactical] No map packs remain. Cleared tactical map.")


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeMapClicked(dashboard: QtCore.QObject, node_uid):
    populate_tactical_node_details(dashboard, node_uid)
    dashboard.ui.tabWidget_tactical.setCurrentIndex(0)
    

def populate_tactical_node_details(dashboard: QtCore.QObject, node_uid):
    node = dashboard.tactical_nodes.get(node_uid)
    if not node:
        dashboard.logger.warning(f"No tactical node record found for UID: {node_uid}")
        return

    previous_uid = getattr(dashboard, "selected_tactical_node_uid", None)
    same_node = previous_uid == node_uid

    dashboard.selected_tactical_node_uid = node_uid

    dashboard.ui.label2_tactical_node_callsign.setText(node.get("callsign", ""))
    dashboard.ui.label2_tactical_node_uuid.setText(node.get("uid", ""))
    dashboard.ui.label2_node_tactical_status.setText(node.get("status", ""))

    dashboard.ui.frame5_tactical2.setEnabled(True)

    if not same_node:
        clear_tactical_node_targets(dashboard)
        rebuild_tactical_node_detections(dashboard, node_uid)
        rebuild_tactical_node_sois(dashboard, node_uid)
        rebuild_tactical_node_artifacts(dashboard, node_uid)

    restore_tactical_node_capabilities(
        dashboard,
        node,
        preserve_current_selection=same_node,
    )

    update_tactical_node_stop_button_state(dashboard, node)

    _updateTacticalNodeInfoFrameState(dashboard)

    update_tactical_node_stream_button_state(dashboard)


def update_tactical_node_stop_button_state(dashboard: QtCore.QObject, node: dict):
    """Never offer a Stop decision when the selected node is offline."""
    button = dashboard.ui.pushButton_tactical_node_stop
    button.setText("Stop Action...")
    uid = str(node.get("uid") or "").strip()
    if not uid or not _tactical_node_is_online(dashboard, uid):
        button.setEnabled(False)
        return

    confirmed = getattr(dashboard, "_tactical_operation_snapshot_confirmed_nodes", set()) or set()
    actions = (getattr(dashboard, "active_plugin_operations", {}) or {}).get(uid, {}) or {}
    active = any(
        isinstance(record, dict)
        and record.get("state") not in {"Completed", "Stopped", "Failed", "Unknown"}
        for record in actions.values()
    )
    busy = uid in (getattr(dashboard, "_tactical_single_stop_requests", set()) or set())
    button.setEnabled(not busy and (uid not in confirmed or active))


def update_tactical_node_stream_button_state(
    dashboard: QtCore.QObject,
):
    enabled = bool(
        getattr(
            dashboard,
            "selected_tactical_node_uid",
            None,
        )
    )

    dashboard.ui.pushButton_tactical_node_video.setEnabled(
        enabled
    )
    dashboard.ui.pushButton_tactical_node_audio.setEnabled(
        enabled
    )


def restore_tactical_node_capabilities(
    dashboard: QtCore.QObject,
    node: dict,
    preserve_current_selection=False,
):
        plugins = node.get("plugins", [])
        actions_by_plugin = node.get("actions", {})

        if plugins:
            update_tactical_node_plugin_combo(
                dashboard,
                plugins,
                preserve_current_selection=preserve_current_selection,
            )
            dashboard.ui.comboBox_tactical_node_plugins.setEnabled(True)
            dashboard.ui.pushButton_tactical_node_select.setEnabled(True)
        else:
            clear_tactical_node_plugin_controls(dashboard)
            return

        selected_plugin = dashboard.ui.comboBox_tactical_node_plugins.currentText().strip()
        action_names = actions_by_plugin.get(selected_plugin, [])

        if action_names:
            update_tactical_node_action_combo(
                dashboard,
                action_names,
                preserve_current_selection=preserve_current_selection,
            )
            dashboard.ui.comboBox_tactical_node_actions.setEnabled(True)
            dashboard.ui.pushButton_tactical_node_customize.setEnabled(True)
        else:
            clear_tactical_node_action_controls(dashboard)


def clear_tactical_node_plugin_controls(dashboard: QtCore.QObject):
    dashboard.ui.comboBox_tactical_node_plugins.blockSignals(True)
    dashboard.ui.comboBox_tactical_node_plugins.clear()
    dashboard.ui.comboBox_tactical_node_plugins.blockSignals(False)

    dashboard.ui.comboBox_tactical_node_plugins.setEnabled(False)
    dashboard.ui.pushButton_tactical_node_select.setEnabled(False)

    clear_tactical_node_action_controls(dashboard)


def clear_tactical_node_action_controls(dashboard: QtCore.QObject):
    dashboard.ui.comboBox_tactical_node_actions.blockSignals(True)
    dashboard.ui.comboBox_tactical_node_actions.clear()
    dashboard.ui.comboBox_tactical_node_actions.blockSignals(False)

    dashboard.ui.comboBox_tactical_node_actions.setEnabled(False)
    dashboard.ui.pushButton_tactical_node_customize.setEnabled(False)
    dashboard.ui.pushButton_tactical_node_execute.setEnabled(False)
    dashboard.ui.pushButton_tactical_node_stop.setEnabled(False)

    clear_tactical_node_action_parameters(dashboard)


def clear_tactical_node_action_parameters(dashboard: QtCore.QObject):
    scroll_area = dashboard.ui.scrollArea_tactical_node_action_parameters
    content_widget = scroll_area.widget()

    if content_widget is not None and content_widget.layout() is not None:
        layout = content_widget.layout()

        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()

            if widget:
                widget.deleteLater()

    dashboard.tactical_action_parameter_widgets = {}


def clear_tactical_ecosystem_plugin_controls(dashboard: QtCore.QObject):
    dashboard.ui.comboBox_tactical_ecosystem_plugins.blockSignals(True)
    dashboard.ui.comboBox_tactical_ecosystem_plugins.clear()
    dashboard.ui.comboBox_tactical_ecosystem_plugins.blockSignals(False)

    dashboard.ui.comboBox_tactical_ecosystem_plugins.setEnabled(False)
    dashboard.ui.pushButton_tactical_ecosystem_select.setEnabled(False)

    clear_tactical_ecosystem_action_controls(dashboard)


def clear_tactical_ecosystem_action_controls(dashboard: QtCore.QObject):
    dashboard.ui.comboBox_tactical_ecosystem_actions.blockSignals(True)
    dashboard.ui.comboBox_tactical_ecosystem_actions.clear()
    dashboard.ui.comboBox_tactical_ecosystem_actions.blockSignals(False)

    dashboard.ui.comboBox_tactical_ecosystem_actions.setEnabled(False)
    dashboard.ui.pushButton_tactical_ecosystem_customize.setEnabled(False)
    dashboard.ui.pushButton_tactical_ecosystem_execute.setEnabled(False)

    clear_tactical_ecosystem_action_parameters(dashboard)


def clear_tactical_ecosystem_action_parameters(dashboard: QtCore.QObject):
    scroll_area = dashboard.ui.scrollArea_tactical_ecosystem_action_parameters
    content_widget = scroll_area.widget()

    if content_widget is not None and content_widget.layout() is not None:
        layout = content_widget.layout()

        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()

            if widget:
                widget.deleteLater()

    dashboard.tactical_ecosystem_action_parameter_widgets = {}


def update_tactical_node_roster_row(dashboard: QtCore.QObject, node_record):
    table = dashboard.ui.tableWidget_tactical_ecosystem

    uid = node_record.get("uid")
    if not uid:
        return

    values = [
        node_record.get("callsign", ""),
        node_record.get("status", ""),
        node_record.get("version", ""),
        format_tactical_time(node_record.get("time", "")),      # Last Seen
    ]

    existing_row = None

    for row in range(table.rowCount()):
        item = table.item(row, 0)
        if item and item.data(QtCore.Qt.UserRole) == uid:
            existing_row = row
            break

    if existing_row is None:
        existing_row = table.rowCount()
        table.insertRow(existing_row)

    for col, value in enumerate(values):
        item = table.item(existing_row, col)

        if item is None:
            item = QtWidgets.QTableWidgetItem()
            table.setItem(existing_row, col, item)

        item.setText(str(value))

        # Store UID on every cell so clicking any column can recover it
        item.setData(QtCore.Qt.UserRole, uid)

    table.resizeColumnsToContents()
    table.resizeRowsToContents()
    table.horizontalHeader().setStretchLastSection(False)
    table.horizontalHeader().setStretchLastSection(True)

    selected_uid = getattr(dashboard, "selected_tactical_node_uid", None)

    if selected_uid == uid:
        dashboard.ui.label2_node_tactical_status.setText(
            node_record.get("status", "")
        )

        update_tactical_node_stop_button_state(
            dashboard,
            node_record,
        )


def format_tactical_time(timestamp):
    if not timestamp:
        return ""

    try:
        # Example:
        # 2026-05-07T16:06:16.832397Z

        dt = datetime.datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        return dt.strftime("%H:%M:%S")

    except Exception:
        return str(timestamp)


def format_detection_time(timestamp):
    if not timestamp:
        return ""

    try:
        ts = float(timestamp)
        dt = datetime.datetime.fromtimestamp(ts)
        return dt.strftime("%H:%M:%S")
    except Exception:
        pass

    return format_tactical_time(timestamp)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemSelectAllNodesClicked(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_ecosystem

    table.selectAll()

    update_selected_tactical_nodes(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemClearSelectionClicked(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_ecosystem

    table.clearSelection()

    update_selected_tactical_nodes(dashboard)


def update_selected_tactical_nodes(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_ecosystem

    selected_uids = []

    for item in table.selectedItems():
        uid = item.data(QtCore.Qt.UserRole)

        if uid and uid not in selected_uids:
            selected_uids.append(uid)

    dashboard.selected_tactical_node_uids = selected_uids

    selected_count = len(selected_uids)

    ref_node = ""
    if selected_uids:
        first_uid = selected_uids[0]

        node = dashboard.tactical_nodes.get(first_uid, {})
        ref_node = node.get("callsign", first_uid)

    dashboard.ui.label2_tactical_ecosystem_selected_nodes.setText(str(selected_count))
    dashboard.ui.label2_tactical_ecosystem_reference_node.setText(str(ref_node))

    dashboard.ui.frame5_tactical_ecosystem2.setEnabled(True)
    dashboard.ui.label2_tactical_ecosystem_selected_nodes.setEnabled(True)
    dashboard.ui.label2_tactical_ecosystem_selected_nodes2.setEnabled(True)
    dashboard.ui.label2_tactical_ecosystem_reference_node.setEnabled(True)
    dashboard.ui.label2_tactical_ecosystem_reference_node2.setEnabled(True)
    dashboard.ui.label2_tactical_ecosystem_plugin.setEnabled(True)
    dashboard.ui.pushButton_tactical_ecosystem_query.setEnabled(True)
    dashboard.ui.pushButton_tactical_ecosystem_stop.setText("Stop Actions...")
    dashboard.ui.pushButton_tactical_ecosystem_stop.setEnabled(bool(selected_uids))

    
@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemNodeRosterDoubleClicked(dashboard, item):
    """
    Selects and zooms to the double-clicked node in the Ecosystem node roster table.
    """
    row = item.row()
    uid_item = dashboard.ui.tableWidget_tactical_ecosystem.item(row, 0)
    if uid_item is None:
        return

    uid = uid_item.data(QtCore.Qt.UserRole)
    if not uid:
        return

    dashboard.selected_tactical_node_uid = uid

    populate_tactical_node_details(dashboard, uid)

    dashboard.ui.tabWidget_tactical.setCurrentIndex(0)

    if hasattr(dashboard, "tactical_map"):
        dashboard.tactical_map.center_on_node(uid)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemPanToNodeClicked(
    dashboard: QtCore.QObject,
):
    """
    Opens the current Node Roster row in the Node tab and centers the map.
    """
    table = dashboard.ui.tableWidget_tactical_ecosystem

    row = table.currentRow()
    if row < 0:
        return

    item = table.item(row, 0)
    if item is None:
        return

    uid = item.data(QtCore.Qt.UserRole)
    if not uid:
        return

    dashboard.selected_tactical_node_uid = uid

    populate_tactical_node_details(
        dashboard,
        uid,
    )

    dashboard.ui.tabWidget_tactical.setCurrentIndex(0)

    if hasattr(dashboard, "tactical_map"):
        dashboard.tactical_map.center_on_node(uid)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeQueryClicked(dashboard):
    """
    Queries the node for its list of plugins.
    """
    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()

    if not uid:
        dashboard.logger.warning(
            "[Tactical] No node UID selected for plugin query."
        )
        return

    clear_tactical_node_plugin_controls(dashboard)

    await dashboard.backend.tacticalNodeQuery(uid, tak_context="node",)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalEcosystemQueryClicked(dashboard):
    """
    Queries the selected reference node for its list of plugins.
    """
    table = dashboard.ui.tableWidget_tactical_ecosystem

    selected_rows = sorted(
        set(index.row() for index in table.selectedIndexes())
    )

    if not selected_rows:
        dashboard.logger.warning(
            "[Tactical] No ecosystem reference node selected for plugin query."
        )
        return

    ref_row = selected_rows[0]
    item = table.item(ref_row, 0)

    if item is None:
        dashboard.logger.warning(
            "[Tactical] Selected ecosystem row does not contain a node UID."
        )
        return

    uid = item.data(QtCore.Qt.UserRole)

    if not uid:
        dashboard.logger.warning(
            "[Tactical] Selected ecosystem row does not contain a valid node UID."
        )
        return

    clear_tactical_ecosystem_plugin_controls(dashboard)

    await dashboard.backend.tacticalNodeQuery(
        uid,
        tak_context="ecosystem",
    )


def update_tactical_ecosystem_action_combo(
    dashboard: QtCore.QObject,
    action_names,
):
    combo = dashboard.ui.comboBox_tactical_ecosystem_actions

    current_text = combo.currentText()

    combo.blockSignals(True)
    combo.clear()
    combo.addItems(sorted(action_names, key=str.casefold))

    if current_text in action_names:
        combo.setCurrentText(current_text)

    combo.blockSignals(False)
    has_actions = bool(action_names)

    combo.setEnabled(has_actions)
    dashboard.ui.pushButton_tactical_ecosystem_customize.setEnabled(has_actions)
    dashboard.ui.label2_tactical_ecosystem_action.setEnabled(has_actions)
    dashboard.ui.pushButton_tactical_ecosystem_execute.setEnabled(has_actions)


def update_tactical_node_plugin_combo(
    dashboard: QtCore.QObject,
    plugin_names,
    preserve_current_selection=False,
):
    combo = dashboard.ui.comboBox_tactical_node_plugins
    current_text = combo.currentText().strip()

    combo.blockSignals(True)
    combo.clear()
    combo.addItems(sorted(plugin_names, key=str.casefold))

    if preserve_current_selection and current_text in plugin_names:
        combo.setCurrentText(current_text)

    combo.blockSignals(False)

    has_plugins = bool(plugin_names)

    combo.setEnabled(has_plugins)
    dashboard.ui.pushButton_tactical_node_select.setEnabled(has_plugins)


def update_tactical_ecosystem_plugin_combo(
    dashboard: QtCore.QObject,
    plugin_names,
):
    combo = dashboard.ui.comboBox_tactical_ecosystem_plugins

    current_text = combo.currentText()

    combo.blockSignals(True)
    combo.clear()
    combo.addItems(sorted(plugin_names, key=str.casefold))

    if current_text in plugin_names:
        combo.setCurrentText(current_text)

    combo.blockSignals(False)

    has_plugins = bool(plugin_names)

    combo.setEnabled(has_plugins)
    dashboard.ui.pushButton_tactical_ecosystem_select.setEnabled(
        has_plugins
    )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeSelectClicked(dashboard):
    """
    Queries the node for its list of plugin actions.
    """
    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()

    plugin_name = str(
        dashboard.ui.comboBox_tactical_node_plugins.currentText()
    ).strip()

    if not uid:
        dashboard.logger.warning(
            "[Tactical] No node UID selected for plugin action query."
        )
        return

    if not plugin_name:
        dashboard.logger.warning(
            "[Tactical] No plugin selected for plugin action query."
        )
        return

    await dashboard.backend.tacticalNodeSelect(
        uid,
        plugin_name,
    )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalEcosystemSelectClicked(dashboard):
    """
    Queries the selected ecosystem reference node for its list of plugin actions.
    """
    table = dashboard.ui.tableWidget_tactical_ecosystem

    selected_rows = sorted(
        set(index.row() for index in table.selectedIndexes())
    )

    if not selected_rows:
        dashboard.logger.warning(
            "[Tactical] No ecosystem reference node selected for plugin action query."
        )
        return

    ref_row = selected_rows[0]
    item = table.item(ref_row, 0)

    if item is None:
        dashboard.logger.warning(
            "[Tactical] Selected ecosystem row does not contain a node UID."
        )
        return

    uid = item.data(QtCore.Qt.UserRole)

    if not uid:
        dashboard.logger.warning(
            "[Tactical] Selected ecosystem row does not contain a valid node UID."
        )
        return

    plugin_name = str(
        dashboard.ui.comboBox_tactical_ecosystem_plugins.currentText()
    ).strip()

    if not plugin_name:
        dashboard.logger.warning(
            "[Tactical] No ecosystem plugin selected for plugin action query."
        )
        return

    clear_tactical_ecosystem_action_controls(dashboard)

    await dashboard.backend.tacticalNodeSelect(
        uid,
        plugin_name,
        tak_context="ecosystem",
    )


def update_tactical_node_action_combo(
    dashboard: QtCore.QObject,
    action_names,
    preserve_current_selection=False,
):
    combo = dashboard.ui.comboBox_tactical_node_actions

    current_text = combo.currentText().strip()

    combo.blockSignals(True)
    combo.clear()
    combo.addItems(sorted(action_names, key=str.casefold))

    if preserve_current_selection and current_text in action_names:
        combo.setCurrentText(current_text)

    combo.blockSignals(False)

    has_actions = bool(action_names)

    combo.setEnabled(has_actions)
    dashboard.ui.pushButton_tactical_node_customize.setEnabled(has_actions)
    dashboard.ui.pushButton_tactical_node_execute.setEnabled(has_actions)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeCustomizeClicked(dashboard):
    """
    Queries the node for its plugin action default input parameters.
    """
    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()

    plugin_name = str(
        dashboard.ui.comboBox_tactical_node_plugins.currentText()
    ).strip()

    action_name = str(
        dashboard.ui.comboBox_tactical_node_actions.currentText()
    ).strip()

    if not uid:
        dashboard.logger.warning(
            "[Tactical] No node UID selected for customize request."
        )
        return

    if not plugin_name:
        dashboard.logger.warning(
            "[Tactical] No plugin selected for customize request."
        )
        return

    if not action_name:
        dashboard.logger.warning(
            "[Tactical] No action selected for customize request."
        )
        return

    await dashboard.backend.tacticalNodeCustomize(
        uid,
        plugin_name,
        action_name,
    )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalEcosystemCustomizeClicked(dashboard):
    """
    Queries the selected ecosystem reference node for plugin action default input parameters.
    """
    table = dashboard.ui.tableWidget_tactical_ecosystem

    selected_rows = sorted(
        set(index.row() for index in table.selectedIndexes())
    )

    if not selected_rows:
        dashboard.logger.warning(
            "[Tactical] No ecosystem reference node selected for customize request."
        )
        return

    ref_row = selected_rows[0]
    item = table.item(ref_row, 0)

    if item is None:
        dashboard.logger.warning(
            "[Tactical] Selected ecosystem row does not contain a node UID."
        )
        return

    uid = item.data(QtCore.Qt.UserRole)

    if not uid:
        dashboard.logger.warning(
            "[Tactical] Selected ecosystem row does not contain a valid node UID."
        )
        return

    plugin_name = str(
        dashboard.ui.comboBox_tactical_ecosystem_plugins.currentText()
    ).strip()

    action_name = str(
        dashboard.ui.comboBox_tactical_ecosystem_actions.currentText()
    ).strip()

    if not plugin_name:
        dashboard.logger.warning(
            "[Tactical] No ecosystem plugin selected for customize request."
        )
        return

    if not action_name:
        dashboard.logger.warning(
            "[Tactical] No ecosystem action selected for customize request."
        )
        return

    clear_tactical_ecosystem_action_parameters(dashboard)

    await dashboard.backend.tacticalNodeCustomize(
        uid,
        plugin_name,
        action_name,
        tak_context="ecosystem",
    )


def make_tactical_parameter_widget_compact(widget):
    """
    Applies compact sizing to generated Tactical action parameter widgets.
    """
    font = widget.font()
    font.setPointSize(max(font.pointSize() - 1, 8))
    widget.setFont(font)

    widget.setMinimumHeight(20)
    widget.setMaximumHeight(24)

    size_policy = widget.sizePolicy()
    size_policy.setVerticalPolicy(QtWidgets.QSizePolicy.Fixed)
    widget.setSizePolicy(size_policy)

    if isinstance(widget, QtWidgets.QAbstractSpinBox):
        widget.setButtonSymbols(QtWidgets.QAbstractSpinBox.UpDownArrows)


def update_tactical_node_action_parameters(
    dashboard,
    plugin_name,
    action_name,
    parameters,
):
    scroll_area = dashboard.ui.scrollArea_tactical_node_action_parameters
    scroll_area.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarAsNeeded)
    scroll_area.setVerticalScrollBarPolicy(QtCore.Qt.ScrollBarAsNeeded)
    scroll_area.setWidgetResizable(True)

    content_widget = scroll_area.widget()

    if content_widget is None:
        content_widget = QtWidgets.QWidget()
        scroll_area.setWidget(content_widget)

    # Reset any minimum width left by the previously selected Action.
    content_widget.setMinimumWidth(0)

    layout = content_widget.layout()

    if layout is None:
        layout = QtWidgets.QVBoxLayout(content_widget)

    layout.setContentsMargins(4, 2, 2, 2)
    layout.setSpacing(4)

    while layout.count():
        item = layout.takeAt(0)

        widget = item.widget()
        if widget:
            widget.deleteLater()

    dashboard.tactical_action_parameter_widgets = {}

    description_text = ""
    parameter_label_texts = []

    for param in parameters:
        param_name = param.get("name", "")

        if param_name == "description":
            description_text = str(param.get("default", ""))
            continue

        if param_name:
            parameter_label_texts.append(
                str(param.get("label") or param_name)
            )

    label_probe = QtWidgets.QLabel()
    parameter_label_font = label_probe.font()
    parameter_label_font.setPointSize(
        max(parameter_label_font.pointSize() - 1, 8)
    )
    label_probe.setFont(parameter_label_font)
    label_metrics = label_probe.fontMetrics()

    parameter_label_width = 125

    if parameter_label_texts:
        parameter_label_width = max(
            125,
            max(
                label_metrics.horizontalAdvance(label_text)
                for label_text in parameter_label_texts
            ),
        )

    # Keep the generated editor usable instead of allowing Qt to collapse it
    # just to avoid a horizontal scrollbar.
    parameter_widget_minimum_width = 105

    # QHBoxLayout contents:
    #   label + spacing + parameter widget + right margin
    parameter_row_minimum_width = (
        parameter_label_width
        + 3
        + parameter_widget_minimum_width
        + 2
    )

    if description_text:
        description_label = QtWidgets.QLabel(description_text)
        description_label.setProperty(
            "uiRole",
            "parameterLabel",
        )
        description_label.setWordWrap(True)
        description_label.setMinimumHeight(18)
        description_label.setMaximumHeight(36)

        description_font = description_label.font()
        description_font.setPointSize(max(description_font.pointSize() - 1, 8))
        description_font.setItalic(True)
        description_label.setFont(description_font)

        layout.addWidget(description_label)

    for param in parameters:
        param_name = param.get("name", "")

        if not param_name:
            continue

        if param_name == "description":
            continue

        row_widget = QtWidgets.QWidget()
        row_widget.setMinimumWidth(parameter_row_minimum_width)
        row_widget.setMinimumHeight(20)
        row_widget.setMaximumHeight(26)

        row_layout = QtWidgets.QHBoxLayout(row_widget)
        row_layout.setContentsMargins(0, 0, 2, 0)
        row_layout.setSpacing(3)

        label_text = param.get("label") or param_name

        label = QtWidgets.QLabel(label_text)
        label.setProperty(
            "uiRole",
            "parameterLabel",
        )
        label.setFixedWidth(parameter_label_width)
        label.setMinimumHeight(20)
        label.setMaximumHeight(24)
        label.setAlignment(QtCore.Qt.AlignRight | QtCore.Qt.AlignVCenter)
        label.setToolTip(label_text)
        label.setFont(parameter_label_font)

        row_layout.addWidget(label)
        row_layout.setStretch(0, 0)

        param_type = param.get("type", "string")
        default = str(param.get("default", ""))
        options = param.get("options", param.get("option", []))

        if options:
            widget = QtWidgets.QComboBox()

            option_strings = [str(option) for option in options]
            widget.addItems(option_strings)

            if default in option_strings:
                widget.setCurrentText(default)

        elif param_type == "number":
            widget = QtWidgets.QDoubleSpinBox()

            decimals = int(param.get("decimals", 3))
            minimum = float(param.get("min", -999999999.0))
            maximum = float(param.get("max", 999999999.0))
            step = float(param.get("step", 1.0))

            widget.setDecimals(decimals)
            widget.setRange(minimum, maximum)
            widget.setSingleStep(step)

            try:
                widget.setValue(float(default))
            except Exception:
                pass

        elif param_type == "integer":
            widget = QtWidgets.QSpinBox()

            minimum = int(param.get("min", -999999999))
            maximum = int(param.get("max", 999999999))
            step = int(param.get("step", 1))

            widget.setRange(minimum, maximum)
            widget.setSingleStep(step)

            try:
                widget.setValue(int(float(default)))
            except Exception:
                pass

        else:
            widget = QtWidgets.QLineEdit(default)

        widget.setObjectName(f"tactical_param_{param_name}")
        widget.setToolTip(param.get("description", ""))

        make_tactical_parameter_widget_compact(widget)
        widget.setMinimumWidth(parameter_widget_minimum_width)

        row_layout.addWidget(widget, 1)

        layout.addWidget(row_widget)

        dashboard.tactical_action_parameter_widgets[param_name] = widget

    layout.addStretch()

    apply_pending_tactical_customize_defaults(dashboard)

    # Give the content widget a real minimum width so QScrollArea can determine
    # when horizontal scrolling is actually required for long labels.
    # This uses the same compact spacing as Inspection.
    # horizontal scrollbar is actually required for long labels.
    content_widget.setMinimumWidth(parameter_row_minimum_width + 8)
    content_widget.adjustSize()

    # Start each newly selected Action at the left side of its parameter panel.
    scroll_area.horizontalScrollBar().setValue(0)
    scroll_area.verticalScrollBar().setValue(0)

    scroll_area.update()


def apply_pending_tactical_customize_defaults(dashboard: QtCore.QObject):
    pending = getattr(
        dashboard,
        "pending_tactical_customize_defaults",
        None,
    )

    if not pending:
        return

    action_name = str(
        dashboard.ui.comboBox_tactical_node_actions.currentText()
    ).strip()

    if pending.get("action_name") != action_name:
        return

    values = pending.get("values", {})

    for param_name, value in values.items():
        widget = dashboard.tactical_action_parameter_widgets.get(param_name)

        if widget is None:
            continue

        if isinstance(widget, QtWidgets.QDoubleSpinBox):
            try:
                widget.setValue(float(value))
            except Exception:
                pass

        elif isinstance(widget, QtWidgets.QSpinBox):
            try:
                widget.setValue(int(float(value)))
            except Exception:
                pass

        elif isinstance(widget, QtWidgets.QComboBox):
            index = widget.findText(str(value))
            if index >= 0:
                widget.setCurrentIndex(index)

        elif isinstance(widget, QtWidgets.QLineEdit):
            widget.setText(str(value))

    dashboard.pending_tactical_customize_defaults = None


def update_tactical_ecosystem_action_parameters(
    dashboard,
    plugin_name,
    action_name,
    parameters,
):
    scroll_area = (
        dashboard.ui.scrollArea_tactical_ecosystem_action_parameters
    )

    scroll_area.setProperty(
        "uiRole",
        "parameterPanel",
    )

    content_widget = scroll_area.widget()

    if content_widget is None:
        content_widget = QtWidgets.QWidget()
        scroll_area.setWidget(content_widget)
        scroll_area.setWidgetResizable(True)

    content_widget.setProperty(
        "uiRole",
        "parameterPanel",
    )

    layout = content_widget.layout()

    if layout is None:
        layout = QtWidgets.QVBoxLayout(content_widget)

    layout.setContentsMargins(4, 2, 4, 2)
    layout.setSpacing(2)

    while layout.count():
        item = layout.takeAt(0)

        widget = item.widget()

        if widget:
            widget.deleteLater()

    dashboard.tactical_ecosystem_action_parameter_widgets = {}

    description_text = ""

    for param in parameters:
        param_name = param.get("name", "")

        if param_name == "description":
            description_text = str(
                param.get(
                    "default",
                    "",
                )
            )
            continue

    if description_text:
        description_label = QtWidgets.QLabel(
            description_text
        )

        description_label.setProperty(
            "uiRole",
            "parameterLabel",
        )

        description_label.setWordWrap(True)
        description_label.setMinimumHeight(18)
        description_label.setMaximumHeight(36)

        description_font = description_label.font()
        description_font.setPointSize(
            max(
                description_font.pointSize() - 1,
                8,
            )
        )
        description_font.setItalic(True)
        description_label.setFont(
            description_font
        )

        layout.addWidget(
            description_label
        )

    for param in parameters:
        param_name = param.get(
            "name",
            "",
        )

        if not param_name:
            continue

        if param_name == "description":
            continue

        row_widget = QtWidgets.QWidget()
        row_widget.setMinimumHeight(20)
        row_widget.setMaximumHeight(26)

        row_layout = QtWidgets.QHBoxLayout(
            row_widget
        )

        row_layout.setContentsMargins(
            0,
            0,
            2,
            0,
        )

        row_layout.setSpacing(3)

        label_text = (
            param.get("label")
            or param_name
        )

        label = QtWidgets.QLabel(
            label_text
        )

        label.setProperty(
            "uiRole",
            "parameterLabel",
        )

        label.setFixedWidth(125)
        label.setMinimumHeight(20)
        label.setMaximumHeight(24)

        label.setAlignment(
            QtCore.Qt.AlignRight
            | QtCore.Qt.AlignVCenter
        )

        label.setToolTip(
            label_text
        )

        label_font = label.font()

        label_font.setPointSize(
            max(
                label_font.pointSize() - 1,
                8,
            )
        )

        label.setFont(
            label_font
        )

        row_layout.addWidget(
            label
        )

        row_layout.setStretch(
            0,
            0,
        )

        param_type = param.get(
            "type",
            "string",
        )

        default = str(
            param.get(
                "default",
                "",
            )
        )

        options = param.get(
            "options",
            param.get(
                "option",
                [],
            ),
        )

        if options:
            widget = QtWidgets.QComboBox()

            option_strings = [
                str(option)
                for option in options
            ]

            widget.addItems(
                option_strings
            )

            if default in option_strings:
                widget.setCurrentText(
                    default
                )

        elif param_type == "number":
            widget = QtWidgets.QDoubleSpinBox()

            decimals = int(
                param.get(
                    "decimals",
                    3,
                )
            )

            minimum = float(
                param.get(
                    "min",
                    -999999999.0,
                )
            )

            maximum = float(
                param.get(
                    "max",
                    999999999.0,
                )
            )

            step = float(
                param.get(
                    "step",
                    1.0,
                )
            )

            widget.setDecimals(
                decimals
            )

            widget.setRange(
                minimum,
                maximum,
            )

            widget.setSingleStep(
                step
            )

            try:
                widget.setValue(
                    float(default)
                )
            except Exception:
                pass

        elif param_type == "integer":
            widget = QtWidgets.QSpinBox()

            minimum = int(
                param.get(
                    "min",
                    -999999999,
                )
            )

            maximum = int(
                param.get(
                    "max",
                    999999999,
                )
            )

            step = int(
                param.get(
                    "step",
                    1,
                )
            )

            widget.setRange(
                minimum,
                maximum,
            )

            widget.setSingleStep(
                step
            )

            try:
                widget.setValue(
                    int(
                        float(default)
                    )
                )
            except Exception:
                pass

        else:
            widget = QtWidgets.QLineEdit(
                default
            )

        widget.setObjectName(
            f"tactical_ecosystem_param_{param_name}"
        )

        widget.setToolTip(
            param.get(
                "description",
                "",
            )
        )

        make_tactical_parameter_widget_compact(
            widget
        )

        row_layout.addWidget(
            widget,
            1,
        )

        layout.addWidget(
            row_widget
        )

        dashboard.tactical_ecosystem_action_parameter_widgets[
            param_name
        ] = widget

    layout.addStretch()

    has_parameters = bool(
        dashboard.tactical_ecosystem_action_parameter_widgets
    )

    dashboard.ui.pushButton_tactical_ecosystem_execute.setEnabled(
        has_parameters
    )

    content_widget.adjustSize()

    dashboard.ui.scrollArea_tactical_ecosystem_action_parameters.setEnabled(
        True
    )

    for widget in [
        scroll_area,
        scroll_area.viewport(),
        content_widget,
    ]:
        widget.style().unpolish(
            widget
        )
        widget.style().polish(
            widget
        )
        widget.update()

    scroll_area.update()


def _tactical_node_display_name(dashboard, uid, peer_uids=None):
    """Return a readable Tactical callsign with a UID suffix for duplicates."""
    uid = str(uid)
    nodes = getattr(dashboard, "tactical_nodes", {}) or {}

    def callsign_for(node_uid):
        node = nodes.get(node_uid, {})
        if not isinstance(node, dict):
            node = {}
        return str(node.get("callsign") or node.get("nickname") or "").strip()

    label = callsign_for(uid)
    if not label:
        return uid[:8]
    if peer_uids and sum(callsign_for(str(peer)) == label for peer in peer_uids) > 1:
        return f"{label} ({uid[:8]})"
    return label


def _tactical_node_is_online(dashboard, uid):
    """Prefer the authoritative HIPRFISR connectivity cache; never guess online."""
    uid = str(uid or "").strip()
    state = (getattr(dashboard, "node_states", {}) or {}).get(uid)
    if isinstance(state, dict) and "connected" in state:
        return bool(state["connected"])
    node = (getattr(dashboard, "tactical_nodes", {}) or {}).get(uid)
    return bool(node.get("connected", False)) if isinstance(node, dict) else False


def _tactical_update_stop_selection(dashboard):
    """Enable selected Stop only for verified Actions on online nodes."""
    dialog = getattr(dashboard, "_tactical_operations_dialog", None)
    if dialog is None:
        return
    confirmed = getattr(dashboard, "_tactical_operation_snapshot_confirmed_nodes", set()) or set()
    mirror = getattr(dashboard, "active_plugin_operations", {}) or {}
    enabled = False
    for item in dialog.operations_table.selectedItems():
        if item.column() != 0:
            continue
        key = item.data(QtCore.Qt.UserRole)
        if not isinstance(key, (tuple, list)) or len(key) != 2:
            continue
        uid, operation_id = map(str, key)
        record = (mirror.get(uid, {}) or {}).get(operation_id)
        if (
            uid in confirmed
            and _tactical_node_is_online(dashboard, uid)
            and isinstance(record, dict)
            and record.get("state") in {"Starting", "Running"}
        ):
            enabled = True
            break
    dialog.stop_selected_button.setEnabled(enabled)


def _tactical_handle_node_connectivity(dashboard, node_uid, connected):
    """Invalidate stale snapshots on loss; re-query the node on reconnection.

    A disconnected Action is UNKNOWN, not Stopped. Only a fresh correlated
    Activity snapshot can establish whether it is still registered on the node.
    """
    uid = str(node_uid or "").strip()
    if not uid:
        return

    confirmed = getattr(dashboard, "_tactical_operation_snapshot_confirmed_nodes", None)
    if confirmed is None:
        confirmed = dashboard._tactical_operation_snapshot_confirmed_nodes = set()
    confirmed.discard(uid)

    requests = getattr(dashboard, "_tactical_operation_snapshot_requests", {}) or {}
    request_ids = getattr(dashboard, "_tactical_operation_snapshot_request_ids", {}) or {}
    requests.pop(uid, None)
    request_ids.pop(uid, None)

    waiters = getattr(dashboard, "_tactical_single_stop_snapshot_waiters", {}) or {}
    waiter = waiters.pop(uid, None)
    if waiter is not None and not waiter.done():
        waiter.set_result(False)  # Never turn disconnection into authorization to Stop.

    recovering = getattr(dashboard, "_tactical_nodes_pending_recovery", None)
    if recovering is None:
        recovering = dashboard._tactical_nodes_pending_recovery = set()
    recovering.add(uid)

    from . import ActionRecovery

    if not connected:
        ActionRecovery.mark_node_disconnected(dashboard, uid)
        operations = (getattr(dashboard, "active_plugin_operations", {}) or {}).get(uid, {}) or {}
        for record in operations.values():
            if not isinstance(record, dict):
                continue
            if record.get("state") not in {"Completed", "Stopped", "Failed", "Unknown"}:
                record["last_known_state"] = record.get("state")
                record["state"] = "Unknown"
        dashboard.logger.warning(
            "[Tactical] Sensor Node %s disconnected; Action states are unverified.", uid
        )
    else:
        ActionRecovery.mark_node_reconnected(dashboard, uid)
        # Do not resume old Stop requests or infer that the old Actions ended.
        # Every reconnect (including first discovery) gets a fresh correlated snapshot.
        dashboard.logger.info(
            "[Tactical] Sensor Node %s online; refreshing authoritative Action state.", uid
        )
        asyncio.create_task(_refresh_tactical_operation_snapshots(dashboard, [uid]))

    if str(getattr(dashboard, "selected_tactical_node_uid", "") or "") == uid:
        node = (getattr(dashboard, "tactical_nodes", {}) or {}).get(uid, {"uid": uid})
        update_tactical_node_stop_button_state(dashboard, node)
    refresh_tactical_operation_manager(dashboard)


def refresh_tactical_operation_manager(dashboard):
    """Display running Actions by callsign while preserving exact operation identities."""
    dialog = getattr(dashboard, "_tactical_operations_dialog", None)
    if dialog is None or not dialog.isVisible():
        return

    table = dialog.operations_table
    selected = set()
    for item in table.selectedItems():
        if item.column() == 0:
            key = item.data(QtCore.Qt.UserRole)
            if key:
                selected.add(tuple(key))

    nodes = list(getattr(dashboard, "_tactical_operations_nodes", []) or [])
    by_node = getattr(dashboard, "active_plugin_operations", {}) or {}
    records = []
    for uid in nodes:
        for operation_id, record in (by_node.get(uid, {}) or {}).items():
            if not isinstance(record, dict) or record.get("state") in {"Completed", "Stopped", "Failed"}:
                continue
            records.append((
                str(uid), str(operation_id), record,
                _tactical_node_display_name(dashboard, uid, nodes),
            ))

    records.sort(key=lambda item: (
        item[3].casefold(),
        str(item[2].get("plugin") or "").casefold(),
        str(item[2].get("operation") or "").casefold(),
        item[1],
    ))

    table.setSortingEnabled(False)
    table.setRowCount(0)
    confirmed = getattr(dashboard, "_tactical_operation_snapshot_confirmed_nodes", set()) or set()
    offline_count = sum(not _tactical_node_is_online(dashboard, uid) for uid in nodes)
    for uid, operation_id, record, node_name in records:
        online = _tactical_node_is_online(dashboard, uid)
        display_state = (
            "Unknown (Offline)" if not online
            else "Verifying..." if uid not in confirmed
            else str(record.get("state") or "Running")
        )
        row_index = table.rowCount()
        table.insertRow(row_index)
        shortened_id = operation_id[:8] + ("..." if len(operation_id) > 8 else "")
        fields = (
            node_name,
            str(record.get("plugin") or ""),
            str(record.get("operation") or ""),
            display_state,
            shortened_id,
        )
        for col, value in enumerate(fields):
            item = QtWidgets.QTableWidgetItem(value)
            item.setFlags(item.flags() & ~QtCore.Qt.ItemIsEditable)
            if col == 0:
                # Stop calls use the real node UID, never a callsign or short ID.
                item.setData(QtCore.Qt.UserRole, (uid, operation_id))
                item.setToolTip(f"Sensor Node UID: {uid}")
            if col == 4:
                item.setData(QtCore.Qt.UserRole, operation_id)
                item.setToolTip(f"Full Operation ID: {operation_id}")
            table.setItem(row_index, col, item)
    table.setSortingEnabled(True)

    selection_model = table.selectionModel()
    for row_index in range(table.rowCount()):
        first_item = table.item(row_index, 0)
        key = tuple(first_item.data(QtCore.Qt.UserRole)) if first_item else ()
        if key in selected:
            selection_model.select(
                table.model().index(row_index, 0),
                QtCore.QItemSelectionModel.Select | QtCore.QItemSelectionModel.Rows,
            )

    # Column sizing is configured on the table's header in open_tactical_operation_manager.
    summary = f"{len(records)} last-known/active Action(s) across {len(nodes)} selected node(s)"
    if offline_count:
        summary += f" — {offline_count} node(s) offline; their Actions are unverified"
    dialog.operation_summary.setText(summary)
    _tactical_update_stop_selection(dashboard)


def reconcile_tactical_operation_snapshot(dashboard, node_uid, operations, requested_at):
    """Merge an Activity snapshot and notify any Node Stop waiting on it."""
    if not requested_at:
        return
    uid = str(node_uid)
    if not _tactical_node_is_online(dashboard, uid):
        return  # Do not reconcile an old reply after the node went offline.
    mirror = getattr(dashboard, "active_plugin_operations", None)
    if mirror is None:
        mirror = dashboard.active_plugin_operations = {}
    active = mirror.setdefault(uid, {})
    event_times = getattr(dashboard, "plugin_operation_last_event_times", {}) or {}
    snapshots = {}
    for entry in operations or []:
        if not isinstance(entry, dict):
            continue
        operation_id = str(entry.get("operation_id") or "").strip()
        if not operation_id:
            continue
        if event_times.get((uid, operation_id), 0) > requested_at:
            continue
        snapshots[operation_id] = {
            "node_uid": uid,
            "operation_id": operation_id,
            "plugin": str(entry.get("plugin") or ""),
            "operation": str(entry.get("activity") or ""),
            "state": "Running",
            "owner": str(entry.get("owner") or ""),
        }
    for operation_id in list(active):
        if event_times.get((uid, operation_id), 0) <= requested_at:
            active.pop(operation_id, None)
    active.update(snapshots)

    confirmed = getattr(dashboard, "_tactical_operation_snapshot_confirmed_nodes", None)
    if confirmed is None:
        confirmed = dashboard._tactical_operation_snapshot_confirmed_nodes = set()
    confirmed.add(uid)
    recovering = getattr(dashboard, "_tactical_nodes_pending_recovery", None)
    if recovering is not None:
        recovering.discard(uid)

    waiters = getattr(dashboard, "_tactical_single_stop_snapshot_waiters", {}) or {}
    waiter = waiters.get(uid)
    if waiter is not None and not waiter.done():
        waiter.set_result(True)

    if str(getattr(dashboard, "selected_tactical_node_uid", "") or "") == uid:
        node = (getattr(dashboard, "tactical_nodes", {}) or {}).get(uid, {"uid": uid})
        update_tactical_node_stop_button_state(dashboard, node)
    refresh_tactical_operation_manager(dashboard)


async def _refresh_tactical_operation_snapshots(dashboard, nodes):
    """Refresh non-busy Sensor Nodes without interfering with Node Stop snapshots."""
    requests = getattr(dashboard, "_tactical_operation_snapshot_requests", None)
    if requests is None:
        requests = dashboard._tactical_operation_snapshot_requests = {}
    request_ids = getattr(dashboard, "_tactical_operation_snapshot_request_ids", None)
    if request_ids is None:
        request_ids = dashboard._tactical_operation_snapshot_request_ids = {}
    waiters = getattr(dashboard, "_tactical_single_stop_snapshot_waiters", {}) or {}
    now = time.monotonic()
    targets = []
    for uid in dict.fromkeys(str(n) for n in nodes if str(n).strip()):
        if not _tactical_node_is_online(dashboard, uid):
            continue  # Cannot validate a disconnected node with a stale snapshot.
        waiter = waiters.get(uid)
        if waiter is not None and not waiter.done():
            continue  # Node Stop is waiting for this node's response.
        previous = requests.get(uid)
        if previous is not None and now - previous < 5.0:
            continue  # Avoid overlapping Activity responses for the same node.
        requests[uid] = time.monotonic()
        request_id = str(uuid.uuid4())
        request_ids[uid] = request_id
        targets.append((uid, request_id))
    results = await asyncio.gather(
        *(dashboard.backend.refreshSensorNodeActivity(uid, log_limit=0, request_id=request_id) for uid, request_id in targets),
        return_exceptions=True,
    )
    for (uid, request_id), result in zip(targets, results):
        if isinstance(result, BaseException):
            # A newer request must never be removed by an older failed request.
            if request_ids.get(uid) == request_id:
                request_ids.pop(uid, None)
                requests.pop(uid, None)
            dashboard.logger.error(f"[Tactical] Activity refresh failed on {uid}: {result}")


async def _stop_selected_tactical_operations(dashboard):
    dialog = getattr(dashboard, "_tactical_operations_dialog", None)
    if dialog is None:
        return
    table = dialog.operations_table
    targets = set()
    for item in table.selectedItems():
        if item.column() == 0:
            key = item.data(QtCore.Qt.UserRole)
            if key:
                targets.add(tuple(key))
    if not targets:
        return
    confirmed = getattr(dashboard, "_tactical_operation_snapshot_confirmed_nodes", set()) or set()
    mirror = getattr(dashboard, "active_plugin_operations", {}) or {}
    allowed = []
    for uid, operation_id in sorted(targets):
        record = (mirror.get(uid, {}) or {}).get(operation_id)
        if (
            uid in confirmed
            and _tactical_node_is_online(dashboard, uid)
            and isinstance(record, dict)
            and record.get("state") in {"Starting", "Running"}
        ):
            allowed.append((uid, operation_id, record, record.get("state")))
        else:
            dashboard.logger.warning(
                "[Tactical] Not stopping unverified/offline Action %s/%s", uid, operation_id
            )
    if not allowed:
        _tactical_update_stop_selection(dashboard)
        return
    for uid, operation_id, record, old_state in allowed:
        record["state"] = "Stopping"
    refresh_tactical_operation_manager(dashboard)
    results = await asyncio.gather(
        *(dashboard.backend.stopPluginOperation(uid, operation_id) for uid, operation_id, _, _ in allowed),
        return_exceptions=True,
    )
    for (uid, operation_id, record, old_state), result in zip(allowed, results):
        if isinstance(result, BaseException):
            dashboard.logger.error(
                f"[Tactical] Stop failed on {uid}/{operation_id}: {result}"
            )
            # A failed send is not proof that an Action has stopped.
            if record.get("state") == "Stopping":
                record["state"] = old_state
    refresh_tactical_operation_manager(dashboard)


async def _stop_all_tactical_operations(dashboard):
    """Confirm Stop All without running a nested Qt event loop under qasync."""
    dialog = getattr(dashboard, "_tactical_operations_dialog", None)
    nodes = list(dict.fromkeys(
        str(uid).strip()
        for uid in (getattr(dashboard, "_tactical_operations_nodes", []) or [])
        if str(uid).strip()
    ))
    if dialog is None or not nodes:
        return
    offline = [uid for uid in nodes if not _tactical_node_is_online(dashboard, uid)]
    if offline:
        dashboard.logger.warning(
            "[Tactical] Stop All cancelled: %s selected node(s) are offline.", len(offline)
        )
        dialog.operation_summary.setText(
            "Stop All unavailable while selected nodes are offline. "
            "Deselect offline nodes and retry."
        )
        return

    # Avoid stacking confirmation dialogs if the user clicks repeatedly.
    if getattr(dashboard, "_tactical_stop_all_confirmation_pending", False):
        return
    dashboard._tactical_stop_all_confirmation_pending = True
    confirmation = None

    try:
        confirmation = QtWidgets.QMessageBox(dialog)
        confirmation.setIcon(QtWidgets.QMessageBox.Warning)
        confirmation.setWindowTitle("Stop All Actions")
        confirmation.setText(
            f"Stop all running plugin Actions on {len(nodes)} selected node(s)?"
        )
        confirmation.setInformativeText(
            "This also stops Actions launched from other Dashboard tabs or TAK."
        )
        confirmation.setStandardButtons(
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.Cancel
        )
        confirmation.setDefaultButton(QtWidgets.QMessageBox.Cancel)
        confirmation.setWindowModality(QtCore.Qt.WindowModal)

        response = asyncio.get_running_loop().create_future()

        def _on_finished(result):
            if not response.done():
                response.set_result(result)

        confirmation.finished.connect(_on_finished)
        confirmation.open()  # Non-blocking: never call question() or exec_() here.
        result = await response
        if result == QtWidgets.QMessageBox.Yes:
            if any(not _tactical_node_is_online(dashboard, uid) for uid in nodes):
                dashboard.logger.warning("[Tactical] Stop All aborted: node disconnected during confirmation.")
                return
            await dashboard.backend.tacticalNodeStop(nodes)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        dashboard.logger.error(
            f"[Tactical] Stop All Actions failed: {exc}", exc_info=True
        )
    finally:
        dashboard._tactical_stop_all_confirmation_pending = False
        if confirmation is not None:
            confirmation.deleteLater()


def open_tactical_operation_manager(dashboard, nodes, refresh=True):
    """Open a modeless Stop Actions dialog; names are visual only, UIDs are authoritative."""
    nodes = list(dict.fromkeys(str(uid).strip() for uid in nodes if str(uid).strip()))
    if not nodes:
        return
    dashboard._tactical_operations_nodes = nodes
    dialog = getattr(dashboard, "_tactical_operations_dialog", None)
    if dialog is None:
        dialog = QtWidgets.QDialog(dashboard)
        dialog.setWindowTitle("Stop Actions")
        dialog.resize(930, 390)
        dialog.setModal(False)
        layout = QtWidgets.QVBoxLayout(dialog)
        dialog.operation_summary = QtWidgets.QLabel(dialog)
        layout.addWidget(dialog.operation_summary)
        table = QtWidgets.QTableWidget(0, 5, dialog)
        table.setHorizontalHeaderLabels(["Node", "Plugin", "Action", "State", "Operation ID"])
        table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        table.setSelectionMode(QtWidgets.QAbstractItemView.ExtendedSelection)
        table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        table.setSortingEnabled(True)
        header = table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QtWidgets.QHeaderView.Stretch)  # Action
        table.setWordWrap(False)
        dialog.operations_table = table
        layout.addWidget(table)

        controls = QtWidgets.QHBoxLayout()
        refresh_button = QtWidgets.QPushButton("Refresh", dialog)
        stop_selected = QtWidgets.QPushButton("Stop Selected Actions", dialog)
        stop_selected.setEnabled(False)
        stop_all_button = QtWidgets.QPushButton("Stop All Actions on Selected Nodes", dialog)
        close_button = QtWidgets.QPushButton("Close", dialog)
        controls.addWidget(refresh_button)
        controls.addWidget(stop_selected)
        controls.addWidget(stop_all_button)
        controls.addStretch()
        controls.addWidget(close_button)
        layout.addLayout(controls)
        dialog.stop_selected_button = stop_selected
        table.itemSelectionChanged.connect(
            lambda: _tactical_update_stop_selection(dashboard)
        )
        refresh_button.clicked.connect(
            lambda: asyncio.create_task(_refresh_tactical_operation_snapshots(
                dashboard, list(getattr(dashboard, "_tactical_operations_nodes", []) or [])
            ))
        )
        stop_selected.clicked.connect(
            lambda: asyncio.create_task(_stop_selected_tactical_operations(dashboard))
        )
        stop_all_button.clicked.connect(
            lambda: asyncio.create_task(_stop_all_tactical_operations(dashboard))
        )
        close_button.clicked.connect(dialog.close)
        dashboard._tactical_operations_dialog = dialog

    title_target = _tactical_node_display_name(dashboard, nodes[0], nodes) if len(nodes) == 1 else f"{len(nodes)} Nodes"
    dialog.setWindowTitle(f"Stop Actions — {title_target}")
    dialog.show()
    dialog.raise_()
    dialog.activateWindow()
    refresh_tactical_operation_manager(dashboard)
    if refresh:
        asyncio.create_task(_refresh_tactical_operation_snapshots(dashboard, nodes))


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeExecuteClicked(dashboard):
    """
    Executes the selected plugin action on the selected tactical node.
    """
    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()

    plugin_name = str(
        dashboard.ui.comboBox_tactical_node_plugins.currentText()
    ).strip()

    action_name = str(
        dashboard.ui.comboBox_tactical_node_actions.currentText()
    ).strip()

    if not uid:
        dashboard.logger.warning(
            "[Tactical] No node UID selected for execute request."
        )
        return

    if not plugin_name:
        dashboard.logger.warning(
            "[Tactical] No plugin selected for execute request."
        )
        return

    if not action_name:
        dashboard.logger.warning(
            "[Tactical] No action selected for execute request."
        )
        return

    parameters = {}

    parameter_widgets = getattr(
        dashboard,
        "tactical_action_parameter_widgets",
        {},
    )

    for parameter_name, widget in parameter_widgets.items():
        if not parameter_name:
            continue

        if isinstance(widget, QtWidgets.QLineEdit):
            parameters[parameter_name] = widget.text()

        elif isinstance(widget, QtWidgets.QComboBox):
            parameters[parameter_name] = widget.currentText()

        elif isinstance(widget, QtWidgets.QDoubleSpinBox):
            parameters[parameter_name] = widget.value()

        elif isinstance(widget, QtWidgets.QSpinBox):
            parameters[parameter_name] = widget.value()

        elif isinstance(widget, QtWidgets.QCheckBox):
            parameters[parameter_name] = widget.isChecked()

        else:
            dashboard.logger.warning(
                f"[Tactical] Unsupported parameter widget for "
                f"{parameter_name}: {type(widget)}"
            )

    # Node UID + Operation ID identifies each launch, including ecosystem groups.
    parameters["operation_id"] = str(uuid.uuid4())
    button = dashboard.ui.pushButton_tactical_node_execute
    was_enabled = button.isEnabled()
    button.setEnabled(False)
    try:
        await dashboard.backend.tacticalNodeExecute(
            [uid],
            plugin_name,
            action_name,
            parameters,
        )
    finally:
        button.setEnabled(was_enabled)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalEcosystemExecuteClicked(dashboard):
    """
    Executes the selected plugin action on the selected ecosystem nodes.
    """
    table = dashboard.ui.tableWidget_tactical_ecosystem

    uids = []

    selected_rows = sorted(
        set(index.row() for index in table.selectedIndexes())
    )

    if not selected_rows:
        dashboard.logger.warning(
            "[Tactical] No ecosystem nodes selected for execute request."
        )
        return

    for row in selected_rows:
        item = table.item(row, 0)

        if item is None:
            continue

        uid = item.data(QtCore.Qt.UserRole)

        if uid and uid not in uids:
            uids.append(uid)

    if not uids:
        dashboard.logger.warning(
            "[Tactical] Selected ecosystem rows do not contain valid node UIDs."
        )
        return

    plugin_name = str(
        dashboard.ui.comboBox_tactical_ecosystem_plugins.currentText()
    ).strip()

    action_name = str(
        dashboard.ui.comboBox_tactical_ecosystem_actions.currentText()
    ).strip()

    if not plugin_name:
        dashboard.logger.warning(
            "[Tactical] No ecosystem plugin selected for execute request."
        )
        return

    if not action_name:
        dashboard.logger.warning(
            "[Tactical] No ecosystem action selected for execute request."
        )
        return

    parameters = {}

    parameter_widgets = getattr(
        dashboard,
        "tactical_ecosystem_action_parameter_widgets",
        {},
    )

    for parameter_name, widget in parameter_widgets.items():
        if not parameter_name:
            continue

        if isinstance(widget, QtWidgets.QLineEdit):
            parameters[parameter_name] = widget.text()

        elif isinstance(widget, QtWidgets.QComboBox):
            parameters[parameter_name] = widget.currentText()

        elif isinstance(widget, QtWidgets.QDoubleSpinBox):
            parameters[parameter_name] = widget.value()

        elif isinstance(widget, QtWidgets.QSpinBox):
            parameters[parameter_name] = widget.value()

        elif isinstance(widget, QtWidgets.QCheckBox):
            parameters[parameter_name] = widget.isChecked()

        else:
            dashboard.logger.warning(
                f"[Tactical] Unsupported ecosystem parameter widget for "
                f"{parameter_name}: {type(widget)}"
            )

    # Node UID + Operation ID identifies each launch, including ecosystem groups.
    parameters["operation_id"] = str(uuid.uuid4())
    button = dashboard.ui.pushButton_tactical_ecosystem_execute
    was_enabled = button.isEnabled()
    button.setEnabled(False)
    try:
        await dashboard.backend.tacticalNodeExecute(
            uids,
            plugin_name,
            action_name,
            parameters,
        )
    finally:
        button.setEnabled(was_enabled)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeStopClicked(dashboard):
    """Stop the only Action directly, or display choices if multiple are running."""
    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()
    if not uid:
        dashboard.logger.warning("[Tactical] No node selected for Stop Action.")
        return
    if not _tactical_node_is_online(dashboard, uid):
        dashboard.logger.warning("[Tactical] Cannot stop Actions on offline node %s.", uid)
        return
    busy = getattr(dashboard, "_tactical_single_stop_requests", None)
    if busy is None:
        busy = dashboard._tactical_single_stop_requests = set()
    if uid in busy:
        return

    # The existing Activity command returns asynchronously through DashboardCallbacks.
    # Never pick an Action to stop from an unverified (possibly stale) local mirror.
    requests = getattr(dashboard, "_tactical_operation_snapshot_requests", None)
    if requests is None:
        requests = dashboard._tactical_operation_snapshot_requests = {}
    if uid in requests:
        # A response is already in flight for this node. Show the manager;
        # do not make a direct-stop decision using a different request's data.
        open_tactical_operation_manager(dashboard, [uid])
        return

    request_ids = getattr(dashboard, "_tactical_operation_snapshot_request_ids", None)
    if request_ids is None:
        request_ids = dashboard._tactical_operation_snapshot_request_ids = {}

    busy.add(uid)
    waiters = getattr(dashboard, "_tactical_single_stop_snapshot_waiters", None)
    if waiters is None:
        waiters = dashboard._tactical_single_stop_snapshot_waiters = {}
    waiter = asyncio.get_running_loop().create_future()
    waiters[uid] = waiter
    requested_at = time.monotonic()
    requests[uid] = requested_at
    request_id = str(uuid.uuid4())
    request_ids[uid] = request_id
    update_tactical_node_stop_button_state(
        dashboard, (getattr(dashboard, "tactical_nodes", {}) or {}).get(uid, {"uid": uid})
    )
    try:
        await dashboard.backend.refreshSensorNodeActivity(uid, log_limit=0, request_id=request_id)
        verified = await asyncio.wait_for(waiter, timeout=4.0)
        if verified is not True or not _tactical_node_is_online(dashboard, uid):
            dashboard.logger.warning("[Tactical] Stop cancelled: node %s disconnected during refresh.", uid)
            return

        actions = [
            (str(operation_id), record)
            for operation_id, record in
            ((getattr(dashboard, "active_plugin_operations", {}) or {}).get(uid, {}) or {}).items()
            if isinstance(record, dict) and record.get("state") not in {"Completed", "Stopped", "Failed"}
        ]
        if len(actions) == 0:
            dashboard.logger.info("[Tactical] No running Actions on the selected node.")
        elif len(actions) == 1:
            operation_id, record = actions[0]
            if record.get("state") in {"Stopping", "Unknown"}:
                dashboard.logger.info("[Tactical] The selected Action is already stopping.")
            else:
                old_state = record.get("state", "Running")
                record["state"] = "Stopping"
                try:
                    if not _tactical_node_is_online(dashboard, uid):
                        record["state"] = old_state
                        return
                    await dashboard.backend.stopPluginOperation(uid, operation_id)
                except Exception:
                    record["state"] = old_state
                    raise
        else:
            open_tactical_operation_manager(dashboard, [uid], refresh=False)
    except asyncio.TimeoutError:
        dashboard.logger.warning(
            "[Tactical] Timed out waiting for an Activity snapshot; opening the Stop Actions dialog."
        )
        if request_ids.get(uid) == request_id:
            request_ids.pop(uid, None)
            requests.pop(uid, None)
        if _tactical_node_is_online(dashboard, uid):
            open_tactical_operation_manager(dashboard, [uid])
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        dashboard.logger.error(f"[Tactical] Stop Action failed: {exc}", exc_info=True)
        if request_ids.get(uid) == request_id:
            request_ids.pop(uid, None)
            requests.pop(uid, None)
        if _tactical_node_is_online(dashboard, uid):
            open_tactical_operation_manager(dashboard, [uid])
    finally:
        if waiters.get(uid) is waiter:
            waiters.pop(uid, None)
        # Clear only the request we placed, not a newer request from the dialog.
        if request_ids.get(uid) == request_id:
            request_ids.pop(uid, None)
            if requests.get(uid) == requested_at:
                requests.pop(uid, None)
        busy.discard(uid)
        if dashboard.ui.label2_tactical_node_uuid.text().strip() == uid:
            node = (getattr(dashboard, "tactical_nodes", {}) or {}).get(uid, {"uid": uid})
            update_tactical_node_stop_button_state(dashboard, node)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalEcosystemStopClicked(dashboard):
    """Choose which Actions to stop across selected ecosystem nodes."""
    table = dashboard.ui.tableWidget_tactical_ecosystem
    selected_rows = sorted(set(index.row() for index in table.selectedIndexes()))
    uids = []
    for row in selected_rows:
        item = table.item(row, 0)
        uid = item.data(QtCore.Qt.UserRole) if item is not None else None
        if uid and uid not in uids:
            uids.append(uid)
    if not uids:
        dashboard.logger.warning("[Tactical] Select one or more ecosystem nodes for Stop Action.")
        return
    open_tactical_operation_manager(dashboard, uids)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalEcosystemRefreshStatusClicked(dashboard):
    """
    Refreshes the status for selected ecosystem nodes.
    """
    table = dashboard.ui.tableWidget_tactical_ecosystem

    uids = []

    selected_rows = sorted(
        set(index.row() for index in table.selectedIndexes())
    )

    if not selected_rows:
        dashboard.logger.warning(
            "[Tactical] No ecosystem nodes selected for status refresh."
        )
        return

    for row in selected_rows:
        item = table.item(row, 0)

        if item is None:
            continue

        uid = item.data(QtCore.Qt.UserRole)

        if uid and uid not in uids:
            uids.append(uid)

    if not uids:
        dashboard.logger.warning(
            "[Tactical] Selected ecosystem rows do not contain valid node UIDs."
        )
        return

    await dashboard.backend.tacticalEcosystemRefreshStatus(uids)


def update_tactical_alert_row(dashboard: QtCore.QObject, alert_record):
    table = dashboard.ui.tableWidget_tactical_ecosystem_alerts

    uid = alert_record.get("uid")
    if not uid:
        return

    values = [
        alert_record.get("type", ""),
        format_tactical_time(alert_record.get("time", "")),
        alert_record.get("summary", ""),
    ]

    existing_row = None

    for row in range(table.rowCount()):
        item = table.item(row, 0)
        if item and item.data(QtCore.Qt.UserRole) == uid:
            existing_row = row
            break

    if existing_row is None:
        existing_row = 0
        table.insertRow(existing_row)

    for col, value in enumerate(values):
        item = table.item(existing_row, col)

        if item is None:
            item = QtWidgets.QTableWidgetItem()
            table.setItem(existing_row, col, item)

        item.setText(str(value))
        item.setData(QtCore.Qt.UserRole, uid)

    table.resizeColumnsToContents()
    table.resizeRowsToContents()
    table.horizontalHeader().setStretchLastSection(False)
    table.horizontalHeader().setStretchLastSection(True)


@QtCore.pyqtSlot(QtCore.QObject, str)
def _slotTacticalAlertMapClicked(dashboard: QtCore.QObject, alert_uid):
    dashboard.ui.tabWidget_tactical.setCurrentIndex(2)  # Ecosystem tab

    select_tactical_alert_row(dashboard, alert_uid)


def select_tactical_alert_row(dashboard: QtCore.QObject, alert_uid):
    table = dashboard.ui.tableWidget_tactical_ecosystem_alerts

    table.clearSelection()

    for row in range(table.rowCount()):
        item = table.item(row, 0)

        if item and item.data(QtCore.Qt.UserRole) == alert_uid:
            table.selectRow(row)
            table.scrollToItem(item, QtWidgets.QAbstractItemView.PositionAtCenter)
            table.setCurrentCell(row, 0)
            return


def clear_tactical_node_pins(dashboard):
    dashboard.tactical_map.clear_node_records()


def clear_tactical_target_pins(dashboard):
    dashboard.tactical_map.clear_target_records()


def clear_tactical_alert_pins(dashboard):
    dashboard.tactical_map.clear_alert_records()


def clear_tactical_detection_pins(dashboard):
    dashboard.tactical_map.clear_detection_records()


def clear_tactical_soi_pins(dashboard):
    dashboard.tactical_map.clear_soi_records()


def clear_tactical_map_pins(dashboard):
    dashboard.tactical_map.clear_overlay_records()


def update_tactical_detection_row(dashboard: QtCore.QObject, detection_record):
    selected_node_uid = getattr(dashboard, "selected_tactical_node_uid", None)
    detection_node_uid = detection_record.get("node_uid")

    if not selected_node_uid:
        return

    if detection_node_uid != selected_node_uid:
        return

    table = dashboard.ui.tableWidget_tactical_node_detections

    uid = detection_record.get("uid")
    if not uid:
        return

    was_empty = table.rowCount() == 0

    values = [
        detection_record.get("frequency", ""),
        detection_record.get("power", ""),
        format_detection_time(detection_record.get("time", "")),
    ]

    tooltip_lines = []
    ssid = str(detection_record.get("ssid") or "").strip()
    bssid = str(detection_record.get("bssid") or "").strip()
    channel = str(detection_record.get("channel") or "").strip()
    vendor = str(detection_record.get("vendor") or "").strip()

    if ssid:
        tooltip_lines.append(f"SSID: {ssid}")
    if bssid:
        tooltip_lines.append(f"BSSID: {bssid}")
    if channel:
        tooltip_lines.append(f"Channel: {channel}")
    if vendor:
        tooltip_lines.append(f"Vendor: {vendor}")

    tooltip = "\n".join(tooltip_lines)

    existing_row = None

    for row in range(table.rowCount()):
        item = table.item(row, 0)
        if item and item.data(QtCore.Qt.UserRole) == uid:
            existing_row = row
            break

    if existing_row is None:
        existing_row = 0
        table.insertRow(0)

    for col, value in enumerate(values):
        item = table.item(existing_row, col)

        if item is None:
            item = QtWidgets.QTableWidgetItem()
            table.setItem(existing_row, col, item)

        item.setText(str(value))
        item.setData(QtCore.Qt.UserRole, uid)
        item.setToolTip(tooltip)

    table.resizeColumnsToContents()
    table.resizeRowsToContents()
    table.horizontalHeader().setStretchLastSection(False)
    table.horizontalHeader().setStretchLastSection(True)

    if was_empty:
        table.selectRow(existing_row)
        table.setCurrentCell(existing_row, 0)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeDetectionRowChanged(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_node_detections

    current_row = table.currentRow()
    if current_row < 0:
        clear_tactical_detection_details(dashboard)
        return

    item = table.item(current_row, 0)
    if item is None:
        clear_tactical_detection_details(dashboard)
        return

    detection_uid = item.data(QtCore.Qt.UserRole)
    if not detection_uid:
        clear_tactical_detection_details(dashboard)
        return

    detection = dashboard.tactical_detections.get(detection_uid)
    if not detection:
        clear_tactical_detection_details(dashboard)
        return

    populate_tactical_detection_details(dashboard, detection)
    enable_tactical_node_detection_details(dashboard, True)


def clear_tactical_detection_details(dashboard: QtCore.QObject):
    dashboard.ui.label2_tactical_node_detection_details.setText("")

    enable_tactical_node_detection_details(dashboard, False)


def populate_tactical_detection_details(
    dashboard: QtCore.QObject,
    detection: dict,
):
    """
    Displays every non-empty detection value except raw transport payloads
    that are better shown separately in a future raw-message viewer.
    """
    hidden_keys = {
        "raw_xml",
        "cot_xml",
        "xml",
        "raw_message",
        "raw_payload",
    }

    def is_empty(value):
        if value is None:
            return True

        if isinstance(value, str):
            return value.strip() in ["", "None"]

        if isinstance(value, (dict, list, tuple, set)):
            return len(value) == 0

        return False

    def make_label(key):
        return str(key).replace("_", " ").strip().title()

    def format_scalar(key, value):
        if key == "time":
            formatted_time = format_detection_time(value)
            if formatted_time:
                return formatted_time

        return str(value)

    def field_label_html(label):
        return (
            "<span style='font-weight:500;'>"
            f"{html.escape(str(label))}:"
            "</span>"
        )

    def append_value(lines, key, value, depth=0):
        normalized_key = str(key).strip().lower()

        if normalized_key in hidden_keys:
            return

        if is_empty(value):
            return

        label = make_label(key)
        indent = "&nbsp;" * (depth * 4)

        if isinstance(value, dict):
            lines.append(
                f"{indent}{field_label_html(label)}"
            )

            for nested_key, nested_value in value.items():
                append_value(
                    lines,
                    nested_key,
                    nested_value,
                    depth + 1,
                )

            return

        if isinstance(value, (list, tuple, set)):
            values = list(value)

            if not values:
                return

            lines.append(
                f"{indent}{field_label_html(label)}"
            )

            for index, item in enumerate(values):
                if is_empty(item):
                    continue

                if isinstance(item, dict):
                    item_label = (
                        item.get("label")
                        or item.get("name")
                        or f"Item {index + 1}"
                    )

                    item_value = item.get("value")

                    if "value" in item and not is_empty(item_value):
                        unit = str(
                            item.get("unit", "")
                            or ""
                        ).strip()

                        display_value = str(item_value)

                        if unit:
                            display_value = (
                                f"{display_value} {unit}"
                            )

                        lines.append(
                            f"{'&nbsp;' * ((depth + 1) * 4)}"
                            f"{field_label_html(item_label)} "
                            f"{html.escape(display_value)}"
                        )

                        remaining = {
                            nested_key: nested_value
                            for nested_key, nested_value in item.items()
                            if nested_key not in {
                                "label",
                                "name",
                                "value",
                                "unit",
                            }
                        }

                        for nested_key, nested_value in remaining.items():
                            append_value(
                                lines,
                                nested_key,
                                nested_value,
                                depth + 2,
                            )

                    else:
                        lines.append(
                            f"{'&nbsp;' * ((depth + 1) * 4)}"
                            f"<span style='font-weight:600;'>"
                            f"{html.escape(str(item_label))}"
                            f"</span>"
                        )

                        for nested_key, nested_value in item.items():
                            append_value(
                                lines,
                                nested_key,
                                nested_value,
                                depth + 2,
                            )

                else:
                    lines.append(
                        f"{'&nbsp;' * ((depth + 1) * 4)}"
                        f"{html.escape(str(item))}"
                    )

            return

        display_value = format_scalar(
            normalized_key,
            value,
        )

        lines.append(
            f"{indent}{field_label_html(label)} "
            f"{html.escape(display_value)}"
        )

    lines = []

    for key, value in detection.items():
        append_value(
            lines,
            key,
            value,
        )

    dashboard.ui.label2_tactical_node_detection_details.setText(
        "<br>".join(lines)
    )

    dashboard.ui.label2_tactical_node_detection_details.setAlignment(
        QtCore.Qt.AlignLeft | QtCore.Qt.AlignTop
    )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeDetectionsPlotClicked(dashboard: QtCore.QObject):
    detection = get_selected_tactical_node_detection(dashboard)
    if not detection:
        return

    plot_tactical_node_detection(dashboard, detection, zoom=False)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeDetectionsPlotZoomClicked(dashboard: QtCore.QObject):
    detection = get_selected_tactical_node_detection(dashboard)
    if not detection:
        return

    plot_tactical_node_detection(dashboard, detection, zoom=True)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeDetectionsPlotAllClicked(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_node_detections

    for row in range(table.rowCount()):
        item = table.item(row, 0)
        if item is None:
            continue

        detection_uid = item.data(QtCore.Qt.UserRole)
        if not detection_uid:
            continue

        detection = dashboard.tactical_detections.get(detection_uid)
        if detection:
            plot_tactical_node_detection(dashboard, detection, zoom=False)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeDetectionsRemoveClicked(dashboard: QtCore.QObject):
    detection = get_selected_tactical_node_detection(dashboard)
    if not detection:
        return

    uid = detection.get("uid")
    if uid:
        dashboard.tactical_map.remove_detection_pin(uid)


def get_selected_tactical_node_detection(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_node_detections

    row = table.currentRow()
    if row < 0:
        return None

    item = table.item(row, 0)
    if item is None:
        return None

    uid = item.data(QtCore.Qt.UserRole)
    if not uid:
        return None

    return dashboard.tactical_detections.get(uid)


def plot_tactical_node_detection(
    dashboard: QtCore.QObject,
    detection: dict,
    zoom=False,
):
    uid = detection.get("uid")
    lat = detection.get("lat")
    lon = detection.get("lon")

    if not uid or lat is None or lon is None:
        return

    ssid = str(detection.get("ssid") or "").strip()
    # A Detection's optional display label is independent of any CoT callsign.
    label = str(detection.get("label") or "").strip() or ssid or detection.get("frequency") or uid

    dashboard.tactical_map.add_detection(
        detection_id=uid,
        lat=lat,
        lon=lon,
        label=label,
    )

    if zoom:
        dashboard.tactical_map.center_on_latlon(lat, lon)


@QtCore.pyqtSlot(QtCore.QObject, str)
def _slotTacticalNodeDetectionMapClicked(dashboard: QtCore.QObject, detection_uid):
    dashboard.ui.tabWidget_tactical.setCurrentIndex(0)
    dashboard.ui.tabWidget_tactical_node.setCurrentIndex(0)

    select_tactical_node_detection_row(dashboard, detection_uid)


def select_tactical_node_detection_row(dashboard: QtCore.QObject, detection_uid):
    table = dashboard.ui.tableWidget_tactical_node_detections

    table.clearSelection()

    for row in range(table.rowCount()):
        item = table.item(row, 0)

        if item and item.data(QtCore.Qt.UserRole) == detection_uid:
            table.selectRow(row)
            table.scrollToItem(item, QtWidgets.QAbstractItemView.PositionAtCenter)
            table.setCurrentCell(row, 0)
            return


@QtCore.pyqtSlot(QtCore.QObject, QtWidgets.QTableWidgetItem)
def _slotTacticalNodeDetectionDoubleClicked(dashboard, item):
    if item is None:
        return

    row = item.row()
    uid_item = dashboard.ui.tableWidget_tactical_node_detections.item(row, 0)
    if uid_item is None:
        return

    detection_uid = uid_item.data(QtCore.Qt.UserRole)
    if not detection_uid:
        return

    detection = dashboard.tactical_detections.get(detection_uid)
    if not detection:
        return

    plot_tactical_node_detection(
        dashboard,
        detection,
        zoom=True,
    )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeDetectionsDeleteRowClicked(
    dashboard: QtCore.QObject,
):
    table = dashboard.ui.tableWidget_tactical_node_detections

    row = table.currentRow()
    if row < 0:
        return

    item = table.item(row, 0)
    if item is None:
        return

    uid = item.data(QtCore.Qt.UserRole)

    if uid:
        dashboard.tactical_detections.pop(uid, None)

        # Remove plotted pin only if present
        dashboard.tactical_map.remove_detection_pin(uid)

    table.removeRow(row)

    if table.rowCount() == 0:
        clear_tactical_detection_details(dashboard)
    else:
        next_row = min(row, table.rowCount() - 1)

        table.selectRow(next_row)
        table.setCurrentCell(next_row, 0)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeDetectionsClearRowsClicked(
    dashboard: QtCore.QObject,
):
    node_uid = getattr(dashboard, "selected_tactical_node_uid", None)

    if not node_uid:
        dashboard.ui.tableWidget_tactical_node_detections.setRowCount(0)
        clear_tactical_detection_details(dashboard)
        return

    detections_to_remove = [
        uid
        for uid, detection in dashboard.tactical_detections.items()
        if detection.get("node_uid") == node_uid
    ]

    for uid in detections_to_remove:
        dashboard.tactical_detections.pop(uid, None)
        dashboard.tactical_map.remove_detection(uid)

    dashboard.ui.tableWidget_tactical_node_detections.setRowCount(0)

    clear_tactical_detection_details(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemDeleteNodeRowClicked(
    dashboard: QtCore.QObject,
):
    table = dashboard.ui.tableWidget_tactical_ecosystem

    row = table.currentRow()
    if row < 0:
        return

    item = table.item(row, 0)
    if item is None:
        return

    uid = item.data(QtCore.Qt.UserRole)
    if not uid:
        return

    # Remove node record and plotted pin
    dashboard.tactical_nodes.pop(uid, None)
    dashboard.tactical_map.remove_node(uid)

    # Remove table row
    table.removeRow(row)

    # Clear selected node state if needed
    if dashboard.selected_tactical_node_uid == uid:
        dashboard.selected_tactical_node_uid = None

    dashboard.selected_tactical_node_uids = [
        x for x in dashboard.selected_tactical_node_uids
        if x != uid
    ]

    # Update selection labels/buttons
    update_selected_tactical_nodes(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemClearNodeRowsClicked(
    dashboard: QtCore.QObject,
):
    # Clear records and plotted pins
    dashboard.tactical_nodes.clear()
    dashboard.tactical_map.clear_node_records()

    # Clear table
    dashboard.ui.tableWidget_tactical_ecosystem.setRowCount(0)

    # Clear selected node state
    dashboard.selected_tactical_node_uid = None
    dashboard.selected_tactical_node_uids = []

    # Reset selection UI
    update_selected_tactical_nodes(dashboard)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalTargetsRefreshTargetsClicked(dashboard):
    """Requests the current Target list from the Hub."""
    from fissure.Dashboard.Slots import TargetsTabSlots

    try:
        dashboard.pending_targets_actions_target_id = getattr(
            dashboard, "selected_targets_actions_target_id", None
        )
        dashboard.selected_targets_actions_target_id = None
        dashboard.tactical_targets = {}
        dashboard.ui.tableWidget_tactical_targets.setRowCount(0)
        clear_tactical_targets_details(dashboard)
        TargetsTabSlots.refresh_targets_view(dashboard)
        await dashboard.backend.tacticalTargetsRefreshTargets()
    except Exception as e:
        dashboard.logger.error(f"[Tactical] Failed requesting target list: {e}")


def update_tactical_target_row(
    dashboard: QtCore.QObject,
    target_record,
):
    table = dashboard.ui.tableWidget_tactical_targets

    target_id = target_record.get("target_id")
    if not target_id:
        return

    display_target_id = shorten_target_id(target_id)

    values = [
        display_target_id,
        target_record.get("type", ""),
        format_tactical_time(target_record.get("updated", "")),
    ]

    existing_row = None

    for row in range(table.rowCount()):
        item = table.item(row, 0)

        if item and item.data(QtCore.Qt.UserRole) == target_id:
            existing_row = row
            break

    if existing_row is None:
        existing_row = 0
        table.insertRow(0)

    for col, value in enumerate(values):
        item = table.item(existing_row, col)

        if item is None:
            item = QtWidgets.QTableWidgetItem()
            table.setItem(existing_row, col, item)

        item.setText(str(value))

        item.setData(QtCore.Qt.UserRole, target_id)

        if col == 0:
            item.setToolTip(target_id)

    table.resizeColumnsToContents()
    table.resizeRowsToContents()
    table.horizontalHeader().setStretchLastSection(False)
    table.horizontalHeader().setStretchLastSection(True)


def shorten_target_id(target_id, max_len=24):
    if not target_id:
        return ""

    if len(target_id) <= max_len:
        return target_id

    prefix_len = 12
    suffix_len = 6

    return (
        target_id[:prefix_len]
        + "..."
        + target_id[-suffix_len:]
    )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsRowSelectionChanged(
    dashboard: QtCore.QObject,
):
    table = dashboard.ui.tableWidget_tactical_targets

    selected_items = table.selectedItems()

    if not selected_items:
        clear_tactical_targets_details(dashboard)
        return

    row = selected_items[0].row()
    id_item = table.item(row, 0)

    if id_item is None:
        clear_tactical_targets_details(dashboard)
        return

    target_id = (
        id_item.data(QtCore.Qt.UserRole)
        or id_item.text()
    )

    target = dashboard.tactical_targets.get(
        target_id,
        {},
    )

    if not isinstance(target, dict) or not target:
        clear_tactical_targets_details(dashboard)
        return

    dashboard.selected_tactical_target_id = target_id

    populate_tactical_targets_details(
        dashboard,
        target,
    )

    enable_tactical_targets_details(
        dashboard,
        True,
    )

    update_tactical_targets_geolocate_button_state(
        dashboard,
        target,
    )


def clear_tactical_targets_details(
    dashboard: QtCore.QObject,
):
    dashboard.selected_tactical_target_id = None

    dashboard.ui.label2_tactical_targets_details.setText("")

    enable_tactical_targets_details(
        dashboard,
        False,
    )

    update_tactical_targets_geolocate_button_state(
        dashboard,
        None,
    )

    _updateTacticalTargetsDownloadDataButton(
        dashboard,
        None,
    )


def enable_tactical_targets_details(
    dashboard: QtCore.QObject,
    enabled=True,
):
    enabled = bool(enabled)

    dashboard.ui.scrollArea_tactical_targets_details.setEnabled(
        enabled
    )

    dashboard.ui.label2_tactical_targets_details.setEnabled(
        enabled
    )

    dashboard.ui.checkBox_tactical_targets_search_similar_targets.setEnabled(
        enabled
    )

    dashboard.ui.pushButton_tactical_targets_query_actions.setEnabled(
        enabled
    )

    if not enabled:
        dashboard.ui.pushButton_tactical_targets_geolocate.setEnabled(
            False
        )

        dashboard.ui.pushButton_tactical_targets_download_data.setText(
            "Download Data"
        )
        dashboard.ui.pushButton_tactical_targets_download_data.setToolTip(
            "Select a Target to download its data."
        )
        dashboard.ui.pushButton_tactical_targets_download_data.setEnabled(
            False
        )


def clear_tactical_node_artifact_details(
    dashboard: QtCore.QObject,
):
    dashboard.selected_tactical_node_artifact_id = None

    dashboard.ui.label2_tactical_node_artifact_details.setText("")

    enable_tactical_artifacts_details(
        dashboard,
        False,
    )


def enable_tactical_artifacts_details(
    dashboard: QtCore.QObject,
    enabled=True,
):
    """
    Enable Tactical artifact controls for the current selection.

    The single artifact action button is stateful:
        Download    when the artifact is not in the Dashboard cache.
        Open Folder when the verified cached path exists.
    """
    enabled = bool(enabled)

    dashboard.ui.scrollArea_tactical_node_artifact_details.setEnabled(
        enabled
    )
    dashboard.ui.label2_tactical_node_artifact_details.setEnabled(
        enabled
    )

    artifact_id = str(
        getattr(
            dashboard,
            "selected_tactical_node_artifact_id",
            "",
        )
        or ""
    ).strip()

    local_path = None

    if enabled and artifact_id:
        try:
            local_path = (
                dashboard.backend
                .artifact_transfer_controller
                .get_local_path(
                    artifact_id
                )
            )
        except Exception:
            local_path = None

    download_button = (
        dashboard.ui
        .pushButton_tactical_node_artifacts_download
    )

    download_button.setEnabled(
        enabled
    )
    download_button.setText(
        "Open Folder"
        if local_path
        else "Download"
    )
    download_button.setToolTip(
        str(
            local_path
            or (
                "Download artifact to the Dashboard cache"
                if enabled
                else ""
            )
        )
    )

    dashboard.ui.pushButton_tactical_node_artifacts_refresh.setEnabled(
        bool(
            getattr(
                dashboard,
                "selected_tactical_node_uid",
                None,
            )
        )
    )


def initialize_tactical_node_artifact_details_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Applies the shared details-panel stylesheet role and adds Full Details,
    Copy, and Select All to the artifact details label.
    """
    scroll_area = (
        dashboard.ui.scrollArea_tactical_node_artifact_details
    )
    content_widget = scroll_area.widget()
    label = dashboard.ui.label2_tactical_node_artifact_details

    scroll_area.setHorizontalScrollBarPolicy(
        QtCore.Qt.ScrollBarAlwaysOff
    )
    scroll_area.setVerticalScrollBarPolicy(
        QtCore.Qt.ScrollBarAsNeeded
    )

    label.setWordWrap(True)
    label.setMinimumWidth(0)

    # Match the programmatic styling used by the other read-only details
    # panels. The shared custom/dark/light stylesheets already target this
    # dynamic property.
    scroll_area.setProperty(
        "uiRole",
        "detailsPanel",
    )

    if content_widget is not None:
        content_widget.setProperty(
            "uiRole",
            "detailsPanel",
        )

    label.setProperty(
        "uiRole",
        "detailsPanel",
    )

    # Re-polish because the dynamic property is assigned after the .ui file
    # and application stylesheet have already been loaded.
    widgets = [
        scroll_area,
        scroll_area.viewport(),
        content_widget,
        label,
    ]

    for widget in widgets:
        if widget is None:
            continue

        widget.style().unpolish(widget)
        widget.style().polish(widget)
        widget.update()

    label.setContextMenuPolicy(
        QtCore.Qt.CustomContextMenu
    )

    label.customContextMenuRequested.connect(
        lambda position: _showTacticalNodeArtifactDetailsContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalNodeArtifactDetailsContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    label = dashboard.ui.label2_tactical_node_artifact_details

    menu = QtWidgets.QMenu(label)

    action_full_details = menu.addAction(
        "Full Details"
    )
    action_full_details.setCheckable(True)
    action_full_details.setChecked(
        bool(
            getattr(
                dashboard,
                "tactical_node_artifact_full_details",
                False,
            )
        )
    )

    menu.addSeparator()

    action_copy = menu.addAction("Copy")
    action_select_all = menu.addAction("Select All")

    has_text = bool(label.text().strip())
    has_selection = bool(label.hasSelectedText())

    action_copy.setEnabled(has_selection)
    action_select_all.setEnabled(has_text)

    selected_action = menu.exec_(
        label.mapToGlobal(position)
    )

    if selected_action == action_full_details:
        dashboard.tactical_node_artifact_full_details = (
            action_full_details.isChecked()
        )

        artifact_id = getattr(
            dashboard,
            "selected_tactical_node_artifact_id",
            None,
        )

        artifact = (
            dashboard.tactical_artifacts.get(artifact_id)
            if artifact_id
            else None
        )

        if isinstance(artifact, dict) and artifact:
            populate_tactical_node_artifact_details(
                dashboard,
                artifact,
            )

    elif selected_action == action_copy:
        selected_text = label.selectedText()

        if selected_text:
            QtWidgets.QApplication.clipboard().setText(
                selected_text
            )

    elif selected_action == action_select_all:
        label.setSelection(
            0,
            len(label.text()),
        )


def _format_tactical_artifact_file_size(value):
    try:
        size = int(value)
    except (TypeError, ValueError):
        return str(value or "")

    units = [
        "B",
        "KB",
        "MB",
        "GB",
        "TB",
    ]

    display_size = float(size)
    unit = units[0]

    for candidate_unit in units:
        unit = candidate_unit

        if display_size < 1024.0 or candidate_unit == units[-1]:
            break

        display_size /= 1024.0

    if unit == "B":
        return f"{size:,} B"

    return f"{display_size:.2f} {unit} ({size:,} bytes)"


def populate_tactical_node_artifact_details(
    dashboard: QtCore.QObject,
    artifact: dict,
):
    """
    Display artifact-level details and the canonical file manifest.

    File paths, sizes, and checksums are shown only from individual manifest
    entries. There is no top-level file_path, file_size, or checksum.
    """
    hidden_keys = {
        "raw_xml",
        "cot_xml",
        "xml",
        "raw_message",
        "raw_payload",
        "data",
        "file_data",
        "contents",
        "artifact_id",
        "node_uid",
        "time",
    }

    def is_empty(value):
        if value is None:
            return True

        if isinstance(value, str):
            return not value.strip()

        if isinstance(
            value,
            (list, tuple, set, dict),
        ):
            return len(value) == 0

        return False

    def display_label(key):
        return (
            str(key)
            .replace("_", " ")
            .strip()
            .title()
        )

    def field_label_html(label):
        return (
            "<span style=\"font-weight: 600;\">"
            f"{html.escape(str(label))}:"
            "</span>"
        )

    def append_value(
        lines,
        key,
        value,
        display_name=None,
        indent="",
    ):
        normalized_key = str(
            key
        ).strip().lower()

        if (
            normalized_key in hidden_keys
            or is_empty(value)
        ):
            return

        label = (
            display_name
            or display_label(key)
        )

        if isinstance(value, dict):
            lines.append(
                f"{indent}"
                f"{field_label_html(label)}"
            )

            for child_key, child_value in value.items():
                append_value(
                    lines,
                    child_key,
                    child_value,
                    indent=(
                        indent
                        + "&nbsp;&nbsp;&nbsp;&nbsp;"
                    ),
                )

            return

        if isinstance(
            value,
            (list, tuple, set),
        ):
            lines.append(
                f"{indent}"
                f"{field_label_html(label)}"
            )

            for index, child_value in enumerate(
                value,
                start=1,
            ):
                append_value(
                    lines,
                    str(index),
                    child_value,
                    display_name=str(index),
                    indent=(
                        indent
                        + "&nbsp;&nbsp;&nbsp;&nbsp;"
                    ),
                )

            return

        if (
            normalized_key
            in {"size", "total_size"}
        ):
            value_text = (
                _format_tactical_artifact_file_size(
                    value
                )
            )
        elif isinstance(value, bool):
            value_text = (
                "Yes"
                if value
                else "No"
            )
        else:
            value_text = str(value)

        lines.append(
            f"{indent}"
            f"{field_label_html(label)} "
            f"{html.escape(value_text)}"
        )

    files = artifact.get("files")
    if not isinstance(files, list):
        files = []

    file_count = int(
        artifact.get(
            "file_count",
            len(files),
        )
        or len(files)
    )

    total_size = int(
        artifact.get(
            "total_size",
            sum(
                int(
                    item.get("size", 0)
                    or 0
                )
                for item in files
                if isinstance(item, dict)
            ),
        )
        or 0
    )

    lines = []

    summary_fields = [
        (
            "Name",
            artifact.get("name"),
        ),
        (
            "Artifact Type",
            artifact.get("artifact_type"),
        ),
        (
            "Files",
            file_count,
        ),
        (
            "Total Size",
            total_size,
        ),
        (
            "Created",
            artifact.get("created_at"),
        ),
        (
            "Modified",
            artifact.get("modified_at"),
        ),
        (
            "Source Node",
            artifact.get("source_id"),
        ),
        (
            "Operation ID",
            artifact.get("operation_id"),
        ),
        (
            "Artifact ID",
            (
                artifact.get("id")
                or artifact.get("artifact_id")
            ),
        ),
    ]

    for label, value in summary_fields:
        if not is_empty(value):
            append_value(
                lines,
                label,
                value,
                display_name=label,
            )

    if files:
        lines.append(
            "<br>"
            "<span style=\"font-weight: 700;\">"
            "Files"
            "</span>"
        )

        for index, file_record in enumerate(
            files,
            start=1,
        ):
            if not isinstance(
                file_record,
                dict,
            ):
                continue

            file_name = str(
                file_record.get("name")
                or file_record.get(
                    "relative_path",
                    "",
                )
                or f"File {index}"
            )

            lines.append(
                "<br>"
                f"<span style=\"font-weight: 600;\">"
                f"{index}. {html.escape(file_name)}"
                f"</span>"
            )

            file_fields = [
                (
                    "Relative Path",
                    file_record.get(
                        "relative_path"
                    ),
                ),
                (
                    "Role",
                    file_record.get("role"),
                ),
                (
                    "Content Type",
                    file_record.get(
                        "content_type"
                    ),
                ),
                (
                    "Size",
                    file_record.get("size"),
                ),
                (
                    "SHA-256",
                    file_record.get("sha256"),
                ),
                (
                    "File ID",
                    file_record.get("id"),
                ),
            ]

            for label, value in file_fields:
                if is_empty(value):
                    continue

                append_value(
                    lines,
                    label,
                    value,
                    display_name=label,
                    indent="&nbsp;&nbsp;&nbsp;&nbsp;",
                )

            file_metadata = file_record.get(
                "metadata"
            )

            if (
                isinstance(file_metadata, dict)
                and file_metadata
            ):
                append_value(
                    lines,
                    "metadata",
                    file_metadata,
                    display_name="File Metadata",
                    indent="&nbsp;&nbsp;&nbsp;&nbsp;",
                )

    full_details = bool(
        getattr(
            dashboard,
            "tactical_node_artifact_full_details",
            False,
        )
    )

    if full_details:
        metadata = artifact.get("metadata")
        relations = artifact.get("relations")

        if (
            isinstance(relations, list)
            and relations
        ):
            lines.append("<br>")
            append_value(
                lines,
                "relations",
                relations,
                display_name="Relations",
            )

        if (
            isinstance(metadata, dict)
            and metadata
        ):
            lines.append("<br>")
            append_value(
                lines,
                "metadata",
                metadata,
                display_name="Metadata",
            )

        handled = {
            "id",
            "artifact_id",
            "source_id",
            "node_uid",
            "operation_id",
            "name",
            "artifact_type",
            "created_at",
            "modified_at",
            "time",
            "files",
            "file_count",
            "total_size",
            "relations",
            "metadata",
        }

        remaining = {
            key: value
            for key, value in artifact.items()
            if key not in handled
            and not is_empty(value)
        }

        if remaining:
            lines.append("<br>")

            for key, value in remaining.items():
                append_value(
                    lines,
                    key,
                    value,
                )

    dashboard.ui.label2_tactical_node_artifact_details.setText(
        "<br>".join(lines)
    )

    dashboard.ui.label2_tactical_node_artifact_details.setAlignment(
        QtCore.Qt.AlignLeft
        | QtCore.Qt.AlignTop
    )


@QtCore.pyqtSlot(QtCore.QObject, str)
def _slotTacticalTargetMapClicked(dashboard: QtCore.QObject, target_id):
    dashboard.ui.tabWidget_tactical.setCurrentIndex(1)  # Targets tab

    table = dashboard.ui.tableWidget_tactical_targets

    for row in range(table.rowCount()):
        id_item = table.item(row, 0)

        if id_item is None:
            continue

        row_target_id = (
            id_item.data(QtCore.Qt.UserRole)
            or id_item.text()
        )

        if row_target_id == target_id:
            table.blockSignals(True)
            table.selectRow(row)
            table.blockSignals(False)

            dashboard.selected_tactical_target_id = target_id

            _slotTacticalTargetsRowSelectionChanged(
                dashboard
            )

            table.scrollToItem(id_item)

            return


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsPlotClicked(dashboard: QtCore.QObject):
    target_id = dashboard.selected_tactical_target_id

    if not target_id:
        return

    target = dashboard.tactical_targets.get(target_id)
    if not target:
        return

    plot_tactical_target(dashboard, target, zoom=False)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsPlotZoomClicked(dashboard: QtCore.QObject):
    target_id = dashboard.selected_tactical_target_id

    if not target_id:
        return

    target = dashboard.tactical_targets.get(target_id)
    if not target:
        return

    plot_tactical_target(dashboard, target, zoom=True)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsRemovePinClicked(dashboard: QtCore.QObject):
    target_id = dashboard.selected_tactical_target_id

    if not target_id:
        return

    dashboard.tactical_map.remove_target_pin(target_id)


@QtCore.pyqtSlot(QtCore.QObject, str)
def _slotTacticalTargetsTableDoubleClicked(dashboard: QtCore.QObject, item):
    if item is None:
        return

    row = item.row()
    table = dashboard.ui.tableWidget_tactical_targets

    id_item = table.item(row, 0)
    if id_item is None:
        return

    target_id = id_item.data(QtCore.Qt.UserRole) or id_item.text()
    target = dashboard.tactical_targets.get(target_id)

    if not target:
        return

    dashboard.selected_tactical_target_id = target_id

    plot_tactical_target(dashboard, target, zoom=True)


def plot_tactical_target(dashboard: QtCore.QObject, target: dict, zoom=False):
    target_id = target.get("target_id")
    if not target_id:
        return

    lat = target.get("lat")
    lon = target.get("lon")

    if lat in [None, "", "None"] or lon in [None, "", "None"]:
        return

    try:
        lat = float(lat)
        lon = float(lon)
    except (TypeError, ValueError):
        return

    ce_m = target.get("ce_m")

    classification = target.get("classification")
    if not isinstance(classification, dict):
        classification = {}

    identity = target.get("identity")
    if not isinstance(identity, dict):
        identity = {}

    wifi = target.get("wifi")
    if not isinstance(wifi, dict):
        wifi = {}

    # Keep the persistent Target ID for map selection and database operations.
    # Only the visible label changes. Prefer recognizable operator/protocol IDs.
    label_candidates = (
        target.get("name"),
        target.get("display_label"),
        target.get("target_label"),
        identity.get("device_id"),
        wifi.get("ssid"),
        wifi.get("bssid"),
        classification.get("display_label"),
        target.get("type"),
    )

    label = str(target_id)
    for candidate in label_candidates:
        if not isinstance(candidate, (str, int, float)):
            continue
        value = str(candidate).strip()
        if value and value.lower() not in {"none", "null", "unknown", "n/a"}:
            label = value
            break

    dashboard.tactical_map.add_target(
        target_id=target_id,
        lat=lat,
        lon=lon,
        label=label,
        ce_m=ce_m,
    )

    if zoom:
        dashboard.tactical_map.center_on_latlon(lat, lon)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsPlotAllClicked(dashboard: QtCore.QObject):
    for target_id, target in dashboard.tactical_targets.items():
        plot_tactical_target(
            dashboard,
            target,
            zoom=False,
        )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsDeleteRowClicked(dashboard: QtCore.QObject):
    from fissure.Dashboard.Slots import TargetsTabSlots

    table = dashboard.ui.tableWidget_tactical_targets
    selected_items = table.selectedItems()
    if not selected_items:
        return

    row = selected_items[0].row()
    id_item = table.item(row, 0)
    if id_item is None:
        return

    target_id = id_item.data(QtCore.Qt.UserRole) or id_item.text()
    dashboard.tactical_map.remove_target(target_id)
    dashboard.tactical_targets.pop(target_id, None)
    table.removeRow(row)

    if dashboard.selected_tactical_target_id == target_id:
        clear_tactical_targets_details(dashboard)

    TargetsTabSlots.refresh_targets_view(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsClearRowsClicked(dashboard: QtCore.QObject):
    from fissure.Dashboard.Slots import TargetsTabSlots

    dashboard.tactical_map.clear_target_records()
    dashboard.tactical_targets.clear()
    dashboard.ui.tableWidget_tactical_targets.setRowCount(0)
    clear_tactical_targets_details(dashboard)
    TargetsTabSlots.refresh_targets_view(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsShowCeRingsToggled(dashboard: QtCore.QObject):
    checked = dashboard.ui.checkBox_tactical_targets_show_ce_rings.isChecked()

    dashboard.tactical_map.set_show_ce_rings(checked)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalDetectionLabelsToggled(dashboard: QtCore.QObject):
    checked = dashboard.ui.checkBox_tactical_detection_labels.isChecked()

    dashboard.tactical_map.set_show_detection_labels(checked)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetLabelsToggled(dashboard: QtCore.QObject):
    checked = dashboard.ui.checkBox_tactical_target_labels.isChecked()

    dashboard.tactical_map.set_show_target_labels(checked)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsRefreshTargetsClicked(dashboard: QtCore.QObject):
    """
    Refreshes the Node > Targets table.

    If the table currently has rows, only refresh those displayed target IDs.
    If the table is empty, repopulate from all current dashboard.tactical_targets.

    Selection behavior:
      - Preserve the previously selected target row if it still exists.
      - If repopulating a full list from empty, select the first row.
    """
    table = dashboard.ui.tableWidget_tactical_node_targets

    previous_selected_target_id = getattr(
        dashboard,
        "selected_tactical_node_target_id",
        None,
    )

    if not previous_selected_target_id:
        current_row = table.currentRow()
        if current_row >= 0:
            item = table.item(current_row, 0)
            if item is not None:
                previous_selected_target_id = (
                    item.data(QtCore.Qt.UserRole)
                    or item.text()
                )

    if previous_selected_target_id:
        previous_selected_target_id = str(previous_selected_target_id)

    visible_target_ids = []

    for row in range(table.rowCount()):
        item = table.item(row, 0)

        if item is None:
            continue

        target_id = item.data(QtCore.Qt.UserRole) or item.text()

        if target_id:
            visible_target_ids.append(str(target_id))

    full_reload = not bool(visible_target_ids)

    update_tactical_node_targets_table(
        dashboard,
        target_ids=visible_target_ids if visible_target_ids else None,
        selected_target_id=previous_selected_target_id,
        select_first_if_no_match=full_reload,
    )


def update_tactical_node_targets_table(
    dashboard: QtCore.QObject,
    target_ids=None,
    selected_target_id=None,
    select_first_if_no_match=False,
):
    """
    Rebuild the Node > Targets table.

    All targets are shown.

    Targets with valid node/target coordinates are sorted first by calculated
    distance. Targets without a usable location are shown afterward with an
    em dash in the Distance column.
    """
    table = dashboard.ui.tableWidget_tactical_node_targets

    table.blockSignals(True)
    table.setRowCount(0)

    dashboard.selected_tactical_node_target_id = None
    clear_tactical_node_target_details(dashboard)

    if target_ids is not None:
        target_ids = {
            str(target_id)
            for target_id in target_ids
            if target_id
        }

    if selected_target_id:
        selected_target_id = str(
            selected_target_id
        )

    node_uid = dashboard.selected_tactical_node_uid

    if not node_uid:
        table.blockSignals(False)
        return

    node = dashboard.tactical_nodes.get(
        node_uid,
        {},
    )

    node_lat = node.get("lat")
    node_lon = node.get("lon")

    node_has_location = (
        fissure.utils.common.is_valid_lat_lon(
            node_lat,
            node_lon,
        )
    )

    located_rows = []
    unlocated_rows = []

    for target_id, target in dashboard.tactical_targets.items():
        target_id = str(target_id)

        if (
            target_ids is not None
            and target_id not in target_ids
        ):
            continue

        target_lat = target.get("lat")
        target_lon = target.get("lon")

        target_has_location = (
            fissure.utils.common.is_valid_lat_lon(
                target_lat,
                target_lon,
            )
        )

        distance_m = None

        if node_has_location and target_has_location:
            try:
                distance_m = (
                    fissure.utils.common.haversine_m(
                        node_lat,
                        node_lon,
                        target_lat,
                        target_lon,
                    )
                )
            except Exception:
                distance_m = None

        row_record = (
            distance_m,
            target_id,
            target,
        )

        if distance_m is None:
            unlocated_rows.append(
                row_record
            )
        else:
            located_rows.append(
                row_record
            )

    located_rows.sort(
        key=lambda item: item[0]
    )

    unlocated_rows.sort(
        key=lambda item: item[1].lower()
    )

    rows = (
        located_rows
        + unlocated_rows
    )

    selected_row = -1

    for distance_m, target_id, target in rows:
        row = table.rowCount()
        table.insertRow(row)

        distance_text = (
            format_tactical_distance(
                distance_m
            )
            if distance_m is not None
            else "—"
        )

        distance_item = QtWidgets.QTableWidgetItem(
            distance_text
        )
        type_item = QtWidgets.QTableWidgetItem(
            str(
                target.get(
                    "type",
                    "",
                )
            )
        )
        state_item = QtWidgets.QTableWidgetItem(
            str(
                target.get(
                    "state",
                    "",
                )
            )
        )

        for item in [
            distance_item,
            type_item,
            state_item,
        ]:
            item.setData(
                QtCore.Qt.UserRole,
                target_id,
            )
            item.setFlags(
                item.flags()
                & ~QtCore.Qt.ItemIsEditable
            )
            item.setToolTip(
                target_id
            )

        if distance_m is None:
            distance_item.setToolTip(
                (
                    f"{target_id}\n"
                    "Distance unavailable because the node or target "
                    "does not have a valid location."
                )
            )

        table.setItem(
            row,
            0,
            distance_item,
        )
        table.setItem(
            row,
            1,
            type_item,
        )
        table.setItem(
            row,
            2,
            state_item,
        )

        if (
            selected_target_id
            and target_id == selected_target_id
        ):
            selected_row = row

    table.resizeColumnsToContents()
    table.resizeRowsToContents()
    table.horizontalHeader().setStretchLastSection(
        False
    )
    table.horizontalHeader().setStretchLastSection(
        True
    )

    table.blockSignals(False)

    if (
        selected_row < 0
        and select_first_if_no_match
        and table.rowCount() > 0
    ):
        selected_row = 0

    if selected_row >= 0:
        table.selectRow(
            selected_row
        )
        table.setCurrentCell(
            selected_row,
            0,
        )
        _slotTacticalNodeTargetsRowSelectionChanged(
            dashboard
        )
    else:
        clear_tactical_node_target_details(
            dashboard
        )


def format_tactical_distance(distance_m):
    try:
        distance_m = float(distance_m)
    except Exception:
        return ""

    if distance_m < 1000:
        return f"{distance_m:.0f} m"

    return f"{distance_m / 1000.0:.2f} km"


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsRowSelectionChanged(
    dashboard: QtCore.QObject,
):
    table = dashboard.ui.tableWidget_tactical_node_targets

    selected_items = table.selectedItems()

    if not selected_items:
        clear_tactical_node_target_details(dashboard)
        return

    row = selected_items[0].row()

    id_item = table.item(row, 0)

    if id_item is None:
        clear_tactical_node_target_details(dashboard)
        return

    target_id = (
        id_item.data(QtCore.Qt.UserRole)
        or id_item.text()
    )

    target = dashboard.tactical_targets.get(
        target_id,
        {},
    )

    dashboard.selected_tactical_node_target_id = target_id

    distance_item = table.item(row, 0)

    distance_text = (
        distance_item.text()
        if distance_item
        else ""
    )

    lat = target.get("lat")
    lon = target.get("lon")
    ce_m = target.get("ce_m")

    location_text = ""

    if (
        lat not in [None, "", "None"]
        and lon not in [None, "", "None"]
    ):
        try:
            location_text = (
                f"{float(lat):.6f}, "
                f"{float(lon):.6f}"
            )
        except Exception:
            location_text = f"{lat}, {lon}"

        if ce_m not in [None, "", "None"]:
            location_text += f"  CE {ce_m} m"

    frequency = target.get(
        "target_frequency_mhz",
        "",
    )

    if frequency not in [None, "", "None"]:
        try:
            frequency = f"{float(frequency):.3f}"
        except Exception:
            pass
    else:
        frequency = ""

    full_target_id = str(
        target.get(
            "target_id",
            target_id,
        )
        or ""
    )

    dashboard.ui.label2_tactical_node_targets_target_id.setText(
        shorten_target_id(
            full_target_id,
            max_len=32,
        )
    )

    dashboard.ui.label2_tactical_node_targets_target_id.setToolTip(
        full_target_id
    )

    dashboard.ui.label2_tactical_node_targets_display_label.setText(
        str(
            target.get(
                "type",
                "",
            )
        )
    )

    dashboard.ui.label2_tactical_node_targets_distance.setText(
        str(distance_text)
    )

    dashboard.ui.label2_tactical_node_targets_state.setText(
        str(
            target.get(
                "state",
                "",
            )
        )
    )

    dashboard.ui.label2_tactical_node_targets_location.setText(
        location_text
    )

    dashboard.ui.label2_tactical_node_targets_frequency.setText(
        str(frequency)
    )

    enable_tactical_node_target_details(
        dashboard,
        True,
    )


def clear_tactical_node_target_details(
    dashboard: QtCore.QObject,
):
    dashboard.selected_tactical_node_target_id = None

    labels = [
        dashboard.ui.label2_tactical_node_targets_target_id,
        dashboard.ui.label2_tactical_node_targets_display_label,
        dashboard.ui.label2_tactical_node_targets_distance,
        dashboard.ui.label2_tactical_node_targets_state,
        dashboard.ui.label2_tactical_node_targets_location,
        dashboard.ui.label2_tactical_node_targets_frequency,
    ]

    for label in labels:
        label.setText("")

    dashboard.ui.label2_tactical_node_targets_target_id.setToolTip("")

    enable_tactical_node_target_details(
        dashboard,
        False,
    )

    update_tactical_targets_geolocate_button_state(
        dashboard,
        None,
    )


def enable_tactical_node_target_details(
    dashboard: QtCore.QObject,
    enabled=True,
):
    widgets = [
        dashboard.ui.frame5_tactical_node_targets_details,
        dashboard.ui.label2_tactical_node_targets_target_id2,
        dashboard.ui.label2_tactical_node_targets_display_label2,
        dashboard.ui.label2_tactical_node_targets_distance2,
        dashboard.ui.label2_tactical_node_targets_state2,
        dashboard.ui.label2_tactical_node_targets_location2,
        dashboard.ui.label2_tactical_node_targets_frequency2,
        dashboard.ui.label2_tactical_node_targets_target_id,
        dashboard.ui.label2_tactical_node_targets_display_label,
        dashboard.ui.label2_tactical_node_targets_distance,
        dashboard.ui.label2_tactical_node_targets_state,
        dashboard.ui.label2_tactical_node_targets_location,
        dashboard.ui.label2_tactical_node_targets_frequency,
        dashboard.ui.pushButton_tactical_node_targets_query_actions,
    ]

    for widget in widgets:
        widget.setEnabled(enabled)

    dashboard.ui.pushButton_tactical_node_targets_refresh_targets.setEnabled(
        bool(
            getattr(
                dashboard,
                "selected_tactical_node_uid",
                None,
            )
        )
    )


def clear_tactical_node_targets(dashboard: QtCore.QObject):
    dashboard.selected_tactical_node_target_id = None

    dashboard.ui.tableWidget_tactical_node_targets.setRowCount(0)

    clear_tactical_node_target_details(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsPlotClicked(dashboard: QtCore.QObject):
    target_id = getattr(dashboard, "selected_tactical_node_target_id", None)
    if not target_id:
        return

    target = dashboard.tactical_targets.get(target_id)
    if not target:
        return

    plot_tactical_target(dashboard, target, zoom=False)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsPlotZoomClicked(dashboard: QtCore.QObject):
    target_id = getattr(dashboard, "selected_tactical_node_target_id", None)
    if not target_id:
        return

    target = dashboard.tactical_targets.get(target_id)
    if not target:
        return

    plot_tactical_target(dashboard, target, zoom=True) 


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsRemoveClicked(dashboard: QtCore.QObject):
    target_id = getattr(dashboard, "selected_tactical_node_target_id", None)
    if not target_id:
        return

    dashboard.tactical_map.remove_target(target_id)       


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeTargetsQueryActionsClicked(dashboard: QtCore.QObject):
    """
    Queries the hub for plugin actions for a selected target.
    """
    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()

    plugin_name = str(
        dashboard.ui.comboBox_tactical_node_plugins.currentText()
    ).strip()

    target_id = getattr(dashboard, "selected_tactical_node_target_id", None)

    if not uid:
        dashboard.logger.warning(
            "[Tactical] No node UID selected for plugin action query."
        )
        return

    if not plugin_name:
        dashboard.logger.warning(
            "[Tactical] No plugin selected for plugin action query."
        )
        return
    
    if not target_id:
        dashboard.logger.warning(
            "[Tactical] No target selected for target action query."
        )
        return
    
    await dashboard.backend.tacticalNodeTargetsQueryActions(
        uid, 
        plugin_name,
        target_id,
    )


@QtCore.pyqtSlot(QtCore.QObject, str)
def _slotTacticalNodeTargetsDoubleClicked(dashboard: QtCore.QObject, item):
    """
    Plots the target on the map from the Node>Targets table.
    """
    _slotTacticalNodeTargetsPlotZoomClicked(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsMoreDetailsClicked(dashboard: QtCore.QObject):
    """
    Selects the matching target row in the Targets tab table from the selected item in the Node>Targets table.
    """
    target_id = getattr(dashboard, "selected_tactical_node_target_id", None)
    if not target_id:
        return

    # Switch to Targets tab
    dashboard.ui.tabWidget_tactical.setCurrentIndex(1)

    table = dashboard.ui.tableWidget_tactical_targets

    for row in range(table.rowCount()):
        id_item = table.item(row, 0)

        if id_item is None:
            continue

        row_target_id = (
            id_item.data(QtCore.Qt.UserRole)
            or id_item.text()
        )

        if row_target_id == target_id:
            table.blockSignals(True)
            table.selectRow(row)
            table.blockSignals(False)

            dashboard.selected_tactical_target_id = target_id

            _slotTacticalTargetsRowSelectionChanged(
                dashboard
            )

            table.scrollToItem(id_item)

            return


def update_tactical_node_soi_row(dashboard: QtCore.QObject, soi_record: dict):
    selected_node_uid = getattr(dashboard, "selected_tactical_node_uid", None)
    soi_node_uid = soi_record.get("node_uid")

    if not selected_node_uid:
        return

    if soi_node_uid != selected_node_uid:
        return

    table = dashboard.ui.tableWidget_tactical_node_sois

    soi_key = soi_record.get("soi_key")
    if not soi_key:
        return

    was_empty = table.rowCount() == 0

    row = None

    for r in range(table.rowCount()):
        item = table.item(r, 0)
        if item and item.data(QtCore.Qt.UserRole) == soi_key:
            row = r
            break

    if row is None:
        row = 0
        table.insertRow(row)

    frequency_text = ""

    frequency_mhz = soi_record.get("frequency_mhz")

    if frequency_mhz not in [None, "", "None"]:
        try:
            frequency_text = f"{float(frequency_mhz):.3f}"
        except Exception:
            frequency_text = str(frequency_mhz)

    frequency_item = QtWidgets.QTableWidgetItem(
        frequency_text
    )

    status_item = QtWidgets.QTableWidgetItem(
        str(soi_record.get("status", ""))
    )

    time_item = QtWidgets.QTableWidgetItem(
        format_detection_time(soi_record.get("time", ""))
    )

    tooltip = (
        f"SOI ID: {soi_record.get('soi_id', '')}\n"
        f"Node ID: {soi_record.get('node_uid', '')}"
    )

    for item in [frequency_item, status_item, time_item]:
        item.setData(QtCore.Qt.UserRole, soi_key)
        item.setToolTip(tooltip)
        item.setFlags(item.flags() & ~QtCore.Qt.ItemIsEditable)

    table.setItem(row, 0, frequency_item)
    table.setItem(row, 1, status_item)
    table.setItem(row, 2, time_item)

    table.resizeColumnsToContents()
    table.resizeRowsToContents()
    table.horizontalHeader().setStretchLastSection(False)
    table.horizontalHeader().setStretchLastSection(True)

    if was_empty:
        table.selectRow(row)
        table.setCurrentCell(row, 0)
    
    if dashboard.selected_tactical_node_soi_id == soi_key:
        _slotTacticalNodeSoisRowSelectionChanged(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeSoisRowSelectionChanged(
    dashboard: QtCore.QObject,
):
    table = dashboard.ui.tableWidget_tactical_node_sois
    selected_items = table.selectedItems()

    if not selected_items:
        clear_tactical_node_soi_details(dashboard)
        return

    row = selected_items[0].row()
    item = table.item(row, 0)

    if item is None:
        clear_tactical_node_soi_details(dashboard)
        return

    soi_key = item.data(QtCore.Qt.UserRole)

    if not soi_key:
        clear_tactical_node_soi_details(dashboard)
        return

    soi = dashboard.tactical_sois.get(soi_key)

    if not isinstance(soi, dict) or not soi:
        clear_tactical_node_soi_details(dashboard)
        return

    dashboard.selected_tactical_node_soi_id = soi_key

    populate_tactical_node_soi_details(
        dashboard,
        soi,
    )

    enable_tactical_node_soi_details(
        dashboard,
        True,
    )


def clear_tactical_node_soi_details(
    dashboard: QtCore.QObject,
):
    dashboard.selected_tactical_node_soi_id = None

    dashboard.ui.label2_tactical_node_soi_details.setText("")

    enable_tactical_node_soi_details(
        dashboard,
        False,
    )


def initialize_tactical_node_soi_details_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Adds a Full Details toggle to the SOI details label context menu.

    QLabel does not expose QTextEdit.createStandardContextMenu(), so Copy and
    Select All are recreated here with the same expected behavior.
    """
    label = dashboard.ui.label2_tactical_node_soi_details

    label.setContextMenuPolicy(
        QtCore.Qt.CustomContextMenu
    )

    label.customContextMenuRequested.connect(
        lambda position: _showTacticalNodeSoiDetailsContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalNodeSoiDetailsContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    label = dashboard.ui.label2_tactical_node_soi_details

    menu = QtWidgets.QMenu(label)

    action_full_details = menu.addAction(
        "Full Details"
    )
    action_full_details.setCheckable(True)
    action_full_details.setChecked(
        bool(
            getattr(
                dashboard,
                "tactical_node_soi_full_details",
                False,
            )
        )
    )

    menu.addSeparator()

    action_copy = menu.addAction("Copy")
    action_select_all = menu.addAction("Select All")

    has_text = bool(
        label.text().strip()
    )
    has_selection = bool(
        label.hasSelectedText()
    )

    action_copy.setEnabled(
        has_selection
    )
    action_select_all.setEnabled(
        has_text
    )

    selected_action = menu.exec_(
        label.mapToGlobal(position)
    )

    if selected_action == action_full_details:
        dashboard.tactical_node_soi_full_details = (
            action_full_details.isChecked()
        )

        soi_key = getattr(
            dashboard,
            "selected_tactical_node_soi_id",
            None,
        )

        soi = (
            dashboard.tactical_sois.get(soi_key)
            if soi_key
            else None
        )

        if isinstance(soi, dict) and soi:
            populate_tactical_node_soi_details(
                dashboard,
                soi,
            )

    elif selected_action == action_copy:
        selected_text = label.selectedText()

        if selected_text:
            QtWidgets.QApplication.clipboard().setText(
                selected_text
            )

    elif selected_action == action_select_all:
        label.setSelection(
            0,
            len(label.text()),
        )


def populate_tactical_node_soi_details(
    dashboard: QtCore.QObject,
    soi: dict,
):
    """
    Display a concise SOI summary or every stored SOI field.

    Compact mode includes counts for cumulative relationships. Full Details is
    field-agnostic and exposes detections, attached artifacts, operation-supplied
    analysis history, and all flexible values associated with the SOI.
    """
    hidden_keys = {
        "raw_xml",
        "cot_xml",
        "xml",
        "raw_message",
        "raw_payload",
    }

    summary_field_groups = [
        (
            "SOI ID",
            ["soi_id", "uid", "id"],
        ),
        (
            "Model Classification",
            [
                "model_classification_display",
                "model_classification",
                "classification",
            ],
        ),
        (
            "Database Classification",
            [
                "database_classification",
                "database_match",
                "database",
            ],
        ),
        (
            "Frequency",
            ["frequency_display", "frequency_mhz", "frequency"],
        ),
        (
            "Latitude",
            ["lat", "latitude"],
        ),
        (
            "Longitude",
            ["lon", "longitude"],
        ),
    ]

    def is_empty(value):
        if value is None:
            return True

        if isinstance(value, str):
            return value.strip() in ["", "None"]

        if isinstance(value, (dict, list, tuple, set)):
            return len(value) == 0

        return False

    def make_label(key):
        return str(key).strip().replace("_", " ").strip().title()

    def field_label_html(label):
        return (
            "<span style='font-weight:500;'>"
            f"{html.escape(str(label))}:"
            "</span>"
        )

    def format_scalar(key, value):
        normalized_key = str(key).strip().lower()

        if normalized_key in {
            "time",
            "timestamp",
            "created_at",
            "updated_at",
            "observation_time",
        }:
            formatted_time = format_detection_time(value)
            if formatted_time:
                return formatted_time

        if normalized_key in {
            "frequency_mhz",
            "center_frequency_mhz",
            "start_frequency_mhz",
            "end_frequency_mhz",
        }:
            try:
                return f"{float(value):.6f} MHz"
            except Exception:
                pass

        if normalized_key in {
            "frequency_hz",
            "center_frequency_hz",
            "start_frequency_hz",
            "end_frequency_hz",
        }:
            try:
                return f"{float(value) / 1e6:.6f} MHz"
            except Exception:
                pass

        if normalized_key in {"frequency", "center_frequency"}:
            try:
                numeric_value = float(value)
                if abs(numeric_value) >= 1e5:
                    return f"{numeric_value / 1e6:.6f} MHz"
                return f"{numeric_value:.6f} MHz"
            except Exception:
                pass

        if normalized_key == "bandwidth_hz":
            try:
                return f"{float(value) / 1e3:.3f} kHz"
            except Exception:
                pass

        if normalized_key == "bandwidth_mhz":
            try:
                return f"{float(value):.6f} MHz"
            except Exception:
                pass

        if normalized_key == "bandwidth":
            try:
                numeric_value = float(value)
                if abs(numeric_value) >= 1e5:
                    return f"{numeric_value / 1e6:.6f} MHz"
                if abs(numeric_value) >= 1e3:
                    return f"{numeric_value / 1e3:.3f} kHz"
                return str(value)
            except Exception:
                pass

        if normalized_key in {
            "power",
            "power_dbm",
            "signal_power_dbm",
        }:
            try:
                return f"{float(value):.1f} dBm"
            except Exception:
                pass

        if normalized_key in {
            "confidence",
            "model_confidence",
            "classification_confidence",
            "database_confidence",
            "model_confidence_pct",
        }:
            try:
                confidence = float(value)
                if 0.0 <= confidence <= 1.0:
                    confidence *= 100.0
                return f"{confidence:.1f}%"
            except Exception:
                pass

        return str(value)

    def first_non_empty_value(candidate_keys):
        for candidate_key in candidate_keys:
            if candidate_key not in soi:
                continue

            value = soi.get(candidate_key)
            if not is_empty(value):
                return candidate_key, value

        return None, None

    def append_value(
        lines,
        key,
        value,
        depth=0,
        display_label=None,
    ):
        normalized_key = str(key).strip().lower()

        if normalized_key in hidden_keys or is_empty(value):
            return

        label = (
            str(display_label)
            if display_label is not None
            else make_label(key)
        )

        indent = "&nbsp;" * (depth * 4)

        if isinstance(value, dict):
            lines.append(f"{indent}{field_label_html(label)}")

            for nested_key, nested_value in value.items():
                append_value(
                    lines,
                    nested_key,
                    nested_value,
                    depth + 1,
                )
            return

        if isinstance(value, (list, tuple, set)):
            values = list(value)
            if not values:
                return

            lines.append(f"{indent}{field_label_html(label)}")

            for index, item in enumerate(values):
                if is_empty(item):
                    continue

                if isinstance(item, dict):
                    item_label = (
                        item.get("label")
                        or item.get("name")
                        or item.get("artifact_id")
                        or item.get("operation_id")
                        or item.get("detection_id")
                        or item.get("event_uid")
                        or f"Item {index + 1}"
                    )

                    lines.append(
                        f"{'&nbsp;' * ((depth + 1) * 4)}"
                        "<span style='font-weight:600;'>"
                        f"{html.escape(str(item_label))}"
                        "</span>"
                    )

                    for nested_key, nested_value in item.items():
                        append_value(
                            lines,
                            nested_key,
                            nested_value,
                            depth + 2,
                        )
                else:
                    lines.append(
                        f"{'&nbsp;' * ((depth + 1) * 4)}"
                        f"{html.escape(str(item))}"
                    )
            return

        display_value = format_scalar(normalized_key, value)
        lines.append(
            f"{indent}{field_label_html(label)} "
            f"{html.escape(display_value)}"
        )

    full_details = bool(
        getattr(
            dashboard,
            "tactical_node_soi_full_details",
            False,
        )
    )

    lines = []

    if full_details:
        for key, value in soi.items():
            append_value(lines, key, value)
    else:
        for display_label, candidate_keys in summary_field_groups:
            actual_key, value = first_non_empty_value(candidate_keys)

            if actual_key is None:
                continue

            append_value(
                lines,
                actual_key,
                value,
                display_label=display_label,
            )

        artifact_count = len(soi.get("artifact_ids", []) or [])
        detection_count = len(
            soi.get("detection_snapshots", []) or []
        )
        analysis_count = len(soi.get("analysis_history", []) or [])

        lines.append(
            f"{field_label_html('Artifacts')} {artifact_count}"
        )
        lines.append(
            f"{field_label_html('Detections')} {detection_count}"
        )
        lines.append(
            f"{field_label_html('Analysis Entries')} {analysis_count}"
        )

    dashboard.ui.label2_tactical_node_soi_details.setText(
        "<br>".join(lines)
    )
    dashboard.ui.label2_tactical_node_soi_details.setAlignment(
        QtCore.Qt.AlignLeft | QtCore.Qt.AlignTop
    )


def enable_tactical_node_soi_details(
    dashboard: QtCore.QObject,
    enabled=True,
):
    widgets = [
        dashboard.ui.scrollArea_tactical_node_soi_details,
        dashboard.ui.label2_tactical_node_soi_details,
        dashboard.ui.pushButton_tactical_node_soi_download_evidence,
        dashboard.ui.pushButton_tactical_node_soi_promote_to_target,
    ]

    for widget in widgets:
        widget.setEnabled(enabled)


def enable_tactical_node_detection_details(
    dashboard: QtCore.QObject,
    enabled=True,
):
    widgets = [
        dashboard.ui.scrollArea_tactical_node_detection_details,
        dashboard.ui.label2_tactical_node_detection_details,
        dashboard.ui.pushButton_tactical_node_detections_promote_to_soi,
        dashboard.ui.pushButton_tactical_node_detections_promote_to_target,
    ]

    for widget in widgets:
        widget.setEnabled(enabled)


def plot_tactical_node_soi(dashboard: QtCore.QObject, soi: dict, zoom=False):
    soi_key = soi.get("soi_key")
    if not soi_key:
        return

    lat = soi.get("lat")
    lon = soi.get("lon")

    if lat in [None, "", "None"] or lon in [None, "", "None"]:
        return

    try:
        lat = float(lat)
        lon = float(lon)
    except Exception:
        return

    label = soi.get("soi_id") or soi_key

    dashboard.tactical_map.add_soi(
        soi_id=soi_key,
        lat=lat,
        lon=lon,
        label=label,
    )

    if zoom:
        dashboard.tactical_map.center_on_latlon(lat, lon)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeSoisPlotClicked(dashboard: QtCore.QObject):
    soi_key = getattr(dashboard, "selected_tactical_node_soi_id", None)
    if not soi_key:
        return

    soi = dashboard.tactical_sois.get(soi_key)
    if not soi:
        return

    plot_tactical_node_soi(dashboard, soi, zoom=False)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeSoisPlotZoomClicked(dashboard: QtCore.QObject):
    soi_key = getattr(dashboard, "selected_tactical_node_soi_id", None)
    if not soi_key:
        return

    soi = dashboard.tactical_sois.get(soi_key)
    if not soi:
        return

    plot_tactical_node_soi(dashboard, soi, zoom=True)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeSoisRemoveClicked(dashboard: QtCore.QObject):
    soi_key = getattr(dashboard, "selected_tactical_node_soi_id", None)
    if not soi_key:
        return

    dashboard.tactical_map.remove_soi(soi_key)


@QtCore.pyqtSlot(QtCore.QObject, QtWidgets.QTableWidgetItem)
def _slotTacticalNodeSoisDoubleClicked(dashboard: QtCore.QObject, item):
    _slotTacticalNodeSoisPlotZoomClicked(dashboard)


@QtCore.pyqtSlot(QtCore.QObject, str)
def _slotTacticalNodeSoiMapClicked(dashboard: QtCore.QObject, soi_key):
    dashboard.ui.tabWidget_tactical.setCurrentIndex(0)  # Node tab

    table = dashboard.ui.tableWidget_tactical_node_sois

    for row in range(table.rowCount()):
        item = table.item(row, 0)
        if item is None:
            continue

        row_soi_key = item.data(QtCore.Qt.UserRole)

        if row_soi_key == soi_key:
            table.blockSignals(True)
            table.selectRow(row)
            table.blockSignals(False)

            dashboard.selected_tactical_node_soi_id = soi_key

            _slotTacticalNodeSoisRowSelectionChanged(dashboard)

            table.scrollToItem(item)
            return


def update_tactical_node_artifact_row(dashboard: QtCore.QObject, artifact_record: dict):
    table = dashboard.ui.tableWidget_tactical_node_artifacts

    artifact_id = artifact_record.get("artifact_id")
    if not artifact_id:
        return

    was_empty = table.rowCount() == 0

    row = None

    for r in range(table.rowCount()):
        item = table.item(r, 0)
        if item and item.data(QtCore.Qt.UserRole) == artifact_id:
            row = r
            break

    if row is None:
        row = 0
        table.insertRow(row)

    name_item = QtWidgets.QTableWidgetItem(
        str(artifact_record.get("name", ""))
    )

    time_item = QtWidgets.QTableWidgetItem(
        format_detection_time(artifact_record.get("time", ""))
    )

    for item in [name_item, time_item]:
        item.setData(QtCore.Qt.UserRole, artifact_id)
        item.setToolTip(f"Artifact ID: {artifact_id}")
        item.setFlags(item.flags() & ~QtCore.Qt.ItemIsEditable)

    table.setItem(row, 0, name_item)
    table.setItem(row, 1, time_item)

    table.resizeColumnsToContents()
    table.resizeRowsToContents()
    table.horizontalHeader().setStretchLastSection(False)
    table.horizontalHeader().setStretchLastSection(True)

    table.selectRow(row)
    table.setCurrentCell(row, 0)
    _slotTacticalNodeArtifactsRowSelectionChanged(dashboard)

    enable_tactical_artifacts_details(dashboard, True)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeSoisDownloadEvidenceClicked(
    dashboard: QtCore.QObject
):
    """
    Download every artifact associated with the selected SOI, rebuild a fresh
    SOI evidence folder from the current record, and open that folder.

    Verified artifact downloads remain in the shared Dashboard cache. The SOI
    folder is a disposable convenience view and is replaced on every request.
    """
    from fissure.Dashboard.SoiEvidenceController import (
        build_soi_evidence_folder,
        collect_soi_artifact_ids,
    )

    soi_key = getattr(
        dashboard,
        "selected_tactical_node_soi_id",
        None,
    )

    if not soi_key:
        return

    soi = dashboard.tactical_sois.get(
        soi_key
    )

    if not isinstance(soi, dict) or not soi:
        return

    artifact_ids = collect_soi_artifact_ids(
        soi
    )

    button = (
        dashboard.ui
        .pushButton_tactical_node_soi_download_evidence
    )

    original_text = button.text()

    button.setEnabled(False)
    button.setText(
        (
            f"Preparing {len(artifact_ids)} Artifacts..."
            if artifact_ids
            else "Preparing Evidence..."
        )
    )

    try:
        evidence_path = (
            await build_soi_evidence_folder(
                dashboard,
                soi,
            )
        )

        dashboard.logger.info(
            "[Tactical] SOI evidence folder rebuilt: "
            f"soi_id={soi_key} "
            f"artifact_count={len(artifact_ids)} "
            f"path={evidence_path}"
        )

    except Exception as exc:
        dashboard.logger.error(
            "[Tactical] SOI evidence preparation failed: "
            f"{exc}"
        )

        QtWidgets.QMessageBox.warning(
            dashboard,
            "SOI Evidence",
            (
                "Unable to prepare the SOI evidence folder.\n\n"
                f"{exc}"
            ),
        )

    finally:
        button.setText(
            original_text or "Download Evidence"
        )
        button.setEnabled(True)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeArtifactsRowSelectionChanged(
    dashboard: QtCore.QObject,
):
    table = dashboard.ui.tableWidget_tactical_node_artifacts

    selected_items = table.selectedItems()

    if not selected_items:
        clear_tactical_node_artifact_details(
            dashboard
        )
        return

    row = selected_items[0].row()

    item = table.item(row, 0)
    if item is None:
        clear_tactical_node_artifact_details(
            dashboard
        )
        return

    artifact_id = item.data(QtCore.Qt.UserRole)
    if not artifact_id:
        clear_tactical_node_artifact_details(
            dashboard
        )
        return

    artifact = dashboard.tactical_artifacts.get(
        artifact_id,
        {},
    )

    if not isinstance(artifact, dict) or not artifact:
        clear_tactical_node_artifact_details(
            dashboard
        )
        return

    dashboard.selected_tactical_node_artifact_id = artifact_id

    populate_tactical_node_artifact_details(
        dashboard,
        artifact,
    )

    enable_tactical_artifacts_details(
        dashboard,
        True,
    )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalTargetsQueryActionsClicked(dashboard: QtCore.QObject):
    """
    Queries the hub for plugin actions for the selected target from the Targets tab.
    Uses the currently selected tactical node and currently selected node plugin.
    """
    target_id = getattr(
        dashboard,
        "selected_tactical_target_id",
        None,
    )

    if not target_id:
        dashboard.logger.warning(
            "[Tactical] No target selected for target action query."
        )
        return

    target = dashboard.tactical_targets.get(target_id)
    if not target:
        dashboard.logger.warning(
            f"[Tactical] Target record not found for target_id={target_id}"
        )
        return

    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()

    plugin_name = str(
        dashboard.ui.comboBox_tactical_node_plugins.currentText()
    ).strip()

    if not uid:
        dashboard.logger.warning(
            "[Tactical] No node UID selected for target action query."
        )
        dashboard.ui.tabWidget_tactical.setCurrentIndex(0)
        return

    if not plugin_name:
        dashboard.logger.warning(
            "[Tactical] No plugin selected for target action query."
        )
        dashboard.ui.tabWidget_tactical.setCurrentIndex(0)
        return

    dashboard.ui.tabWidget_tactical.setCurrentIndex(0)

    await dashboard.backend.tacticalNodeTargetsQueryActions(
        uid,
        plugin_name,
        target_id,
    )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeDetectionsPromoteToSoiClicked(
    dashboard: QtCore.QObject,
):
    """
    Promote the complete selected Tactical detection directly to an
    authoritative SOI at HIPRFISR.
    """
    detection = get_selected_tactical_node_detection(
        dashboard
    )

    if not detection:
        dashboard.logger.warning(
            "[Tactical] Select a detection before promoting it to an SOI."
        )
        return

    await dashboard.backend.promoteDetection(
        detection=dict(detection),
        destination="soi",
    )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeDetectionsPromoteToTargetClicked(
    dashboard: QtCore.QObject,
):
    """
    Promote the complete selected Tactical detection directly to an
    authoritative Target at HIPRFISR.
    """
    detection = get_selected_tactical_node_detection(
        dashboard
    )

    if not detection:
        dashboard.logger.warning(
            "[Tactical] Select a detection before promoting it to a Target."
        )
        return

    await dashboard.backend.promoteDetection(
        detection=dict(detection),
        destination="target",
    )


def _tactical_soi_nonempty_value(value):
    if value is None:
        return False

    if isinstance(value, str):
        return value.strip() not in (
            "",
            "None",
            "null",
        )

    if isinstance(
        value,
        (
            dict,
            list,
            tuple,
            set,
        ),
    ):
        return bool(value)

    return True


def _tactical_soi_collect_target_identity(
    soi: dict,
):
    """
    Build a flexible Target identity/communications snapshot from an SOI.

    The operation that updated the SOI remains responsible for deciding what
    information belongs there. Promotion preserves useful identity and
    communications context while omitting obvious signal-analysis internals.
    """
    identity = {}

    preferred_containers = (
        "target_attributes",
        "identity",
        "identifiers",
        "communications",
        "protocol_details",
    )

    for container_name in preferred_containers:
        container = soi.get(container_name)

        if isinstance(container, dict):
            for key, value in container.items():
                if _tactical_soi_nonempty_value(value):
                    identity[key] = value

    summary = soi.get("summary")

    if not isinstance(summary, dict):
        summary = {}

    for container_name in preferred_containers:
        container = summary.get(container_name)

        if isinstance(container, dict):
            for key, value in container.items():
                if _tactical_soi_nonempty_value(value):
                    identity[key] = value

    useful_keys = (
        "protocol",
        "protocol_name",
        "protocol_subtype",
        "subtype",
        "channel",
        "channel_number",
        "channel_name",
        "network",
        "network_id",
        "service",
        "service_id",
        "talkgroup",
        "talkgroup_id",
        "callsign",
        "hostname",
        "device_name",
        "device_id",
        "serial",
        "serial_number",
        "mac",
        "mac_address",
        "source_mac",
        "destination_mac",
        "bssid",
        "ssid",
        "ip",
        "ip_address",
        "source_ip",
        "destination_ip",
        "imsi",
        "imei",
        "subscriber_id",
        "unit_id",
        "uuid",
        "manufacturer",
        "model",
        "communicates_with",
        "peers",
        "contacts",
        "notes",
    )

    for key in useful_keys:
        value = soi.get(key)

        if not _tactical_soi_nonempty_value(value):
            value = summary.get(key)

        if _tactical_soi_nonempty_value(value):
            identity[key] = value

    attributes = soi.get("attributes")

    if not isinstance(attributes, dict):
        attributes = summary.get("attributes")

    if isinstance(attributes, dict):
        excluded_attribute_keys = {
            "artifact_id",
            "artifact_ids",
            "artifact_links",
            "analysis_history",
            "detection_snapshots",
            "detection_ids",
            "frequency",
            "frequency_hz",
            "frequency_mhz",
            "sample_rate",
            "sample_rate_hz",
            "bandwidth",
            "bandwidth_hz",
            "power",
            "power_db",
            "power_dbm",
            "rssi",
            "rssi_dbm",
            "snr",
            "snr_db",
            "noise_floor",
            "noise_floor_db",
            "confidence",
            "model_confidence",
            "model_confidence_pct",
            "fft",
            "fft_size",
            "window",
            "window_type",
            "iq",
            "iq_data",
            "feature_vector",
            "features",
            "analysis",
            "analysis_result",
            "analysis_results",
            "parameters",
        }

        useful_tokens = (
            "id",
            "mac",
            "ip",
            "serial",
            "uuid",
            "callsign",
            "hostname",
            "protocol",
            "subtype",
            "channel",
            "network",
            "service",
            "talkgroup",
            "ssid",
            "bssid",
            "imsi",
            "imei",
            "subscriber",
            "manufacturer",
            "model",
            "peer",
            "contact",
            "communicat",
            "source",
            "destination",
            "address",
            "name",
            "note",
        )

        for key, value in attributes.items():
            normalized_key = str(key or "").strip().lower()

            if (
                not normalized_key
                or normalized_key in excluded_attribute_keys
                or not _tactical_soi_nonempty_value(value)
            ):
                continue

            if any(
                token in normalized_key
                for token in useful_tokens
            ):
                identity.setdefault(
                    str(key),
                    value,
                )

    return identity


async def _tactical_soi_choose_target_label(
    dashboard,
    soi: dict,
):
    """
    Return the Target label selected from the current SOI classifications.

    Clear results promote immediately. Conflicting or low-confidence results
    use a nonblocking QDialog so Dashboard async tasks continue running.
    """
    import asyncio

    database_label = str(
        soi.get("database_classification", "")
        or ""
    ).strip()

    model_label = str(
        soi.get("model_classification", "")
        or ""
    ).strip()

    current_label = str(
        soi.get("classification", "")
        or soi.get("display_label", "")
        or model_label
        or database_label
        or "SOI"
    ).strip()

    confidence_value = (
        soi.get("model_confidence_pct")
        if soi.get("model_confidence_pct") is not None
        else soi.get("model_confidence")
    )

    try:
        model_confidence = float(
            confidence_value
        )
    except Exception:
        model_confidence = None

    default_label = (
        model_label
        or database_label
        or current_label
        or "SOI"
    )

    labels_conflict = (
        bool(database_label)
        and bool(model_label)
        and database_label.casefold()
        != model_label.casefold()
    )

    low_confidence = (
        bool(model_label)
        and model_confidence is not None
        and model_confidence < 80.0
    )

    if not labels_conflict and not low_confidence:
        return default_label

    dialog = QtWidgets.QDialog(dashboard)
    dialog.setObjectName(
        "MessageDialog"
    )
    dialog.setWindowTitle(
        "Target Promotion"
    )
    dialog.setModal(True)
    dialog.setMinimumWidth(560)
    dialog.setSizeGripEnabled(False)

    root_layout = QtWidgets.QVBoxLayout(
        dialog
    )
    root_layout.setContentsMargins(
        10,
        10,
        10,
        10,
    )
    root_layout.setSpacing(0)

    header_label = QtWidgets.QLabel(
        "Review Target Classification",
        dialog,
    )
    header_label.setObjectName(
        "label1_target_classification_title"
    )
    header_label.setMinimumHeight(22)

    root_layout.addWidget(
        header_label
    )

    content_frame = QtWidgets.QFrame(
        dialog
    )
    content_frame.setObjectName(
        "frame1_target_classification_content"
    )

    content_layout = QtWidgets.QVBoxLayout(
        content_frame
    )
    content_layout.setContentsMargins(
        14,
        12,
        14,
        12,
    )
    content_layout.setSpacing(12)

    prompt_label = QtWidgets.QLabel(
        "Review the available classifications before creating the Target.",
        content_frame,
    )
    prompt_label.setObjectName(
        "label2_target_classification_prompt"
    )
    prompt_label.setWordWrap(True)

    content_layout.addWidget(
        prompt_label
    )

    results_layout = QtWidgets.QGridLayout()
    results_layout.setContentsMargins(
        6,
        0,
        6,
        0,
    )
    results_layout.setHorizontalSpacing(14)
    results_layout.setVerticalSpacing(7)
    results_layout.setColumnStretch(
        1,
        1,
    )

    row = 0

    if model_label:
        model_value = model_label

        if model_confidence is not None:
            model_value += (
                f" ({model_confidence:.0f}%)"
            )

        model_name_label = QtWidgets.QLabel(
            "Model:",
            content_frame,
        )
        model_name_label.setObjectName(
            "label2_target_classification_model_name"
        )
        model_name_label.setAlignment(
            QtCore.Qt.AlignRight
            | QtCore.Qt.AlignVCenter
        )

        model_value_label = QtWidgets.QLabel(
            model_value,
            content_frame,
        )
        model_value_label.setObjectName(
            "label2_target_classification_model_value"
        )
        model_value_label.setTextInteractionFlags(
            QtCore.Qt.TextSelectableByMouse
        )

        results_layout.addWidget(
            model_name_label,
            row,
            0,
        )
        results_layout.addWidget(
            model_value_label,
            row,
            1,
        )

        row += 1

    if database_label:
        database_name_label = QtWidgets.QLabel(
            "Database:",
            content_frame,
        )
        database_name_label.setObjectName(
            "label2_target_classification_database_name"
        )
        database_name_label.setAlignment(
            QtCore.Qt.AlignRight
            | QtCore.Qt.AlignVCenter
        )

        database_value_label = QtWidgets.QLabel(
            database_label,
            content_frame,
        )
        database_value_label.setObjectName(
            "label2_target_classification_database_value"
        )
        database_value_label.setTextInteractionFlags(
            QtCore.Qt.TextSelectableByMouse
        )

        results_layout.addWidget(
            database_name_label,
            row,
            0,
        )
        results_layout.addWidget(
            database_value_label,
            row,
            1,
        )

    content_layout.addLayout(
        results_layout
    )

    selection_layout = QtWidgets.QGridLayout()
    selection_layout.setContentsMargins(
        0,
        0,
        0,
        0,
    )
    selection_layout.setHorizontalSpacing(12)
    selection_layout.setColumnStretch(
        1,
        1,
    )

    selection_label = QtWidgets.QLabel(
        "Target Classification:",
        content_frame,
    )
    selection_label.setObjectName(
        "label2_target_classification_selection"
    )
    selection_label.setAlignment(
        QtCore.Qt.AlignRight
        | QtCore.Qt.AlignVCenter
    )

    classification_combo = QtWidgets.QComboBox(
        content_frame
    )
    classification_combo.setObjectName(
        "comboBox_target_classification"
    )
    classification_combo.setMinimumWidth(
        340
    )
    classification_combo.setSizePolicy(
        QtWidgets.QSizePolicy.Expanding,
        QtWidgets.QSizePolicy.Fixed,
    )

    choices = []
    seen = set()

    def add_choice(
        label,
        source_text,
    ):
        clean_label = str(
            label or ""
        ).strip()

        if (
            not clean_label
            or clean_label.casefold() in seen
        ):
            return

        seen.add(
            clean_label.casefold()
        )
        choices.append(
            (
                clean_label,
                source_text,
            )
        )

    if model_label:
        source_text = "Model"

        if model_confidence is not None:
            source_text += (
                f", {model_confidence:.0f}%"
            )

        add_choice(
            model_label,
            source_text,
        )

    if database_label:
        add_choice(
            database_label,
            "Database",
        )

    add_choice(
        current_label,
        "Current SOI",
    )

    for label, source_text in choices:
        classification_combo.addItem(
            f"{label} ({source_text})",
            label,
        )

    default_index = (
        classification_combo.findData(
            default_label
        )
    )

    if default_index >= 0:
        classification_combo.setCurrentIndex(
            default_index
        )

    selection_layout.addWidget(
        selection_label,
        0,
        0,
    )
    selection_layout.addWidget(
        classification_combo,
        0,
        1,
    )

    content_layout.addLayout(
        selection_layout
    )

    button_layout = QtWidgets.QHBoxLayout()
    button_layout.setContentsMargins(
        0,
        2,
        0,
        0,
    )
    button_layout.setSpacing(10)
    button_layout.addStretch(1)

    promote_button = QtWidgets.QPushButton(
        "Promote to Target",
        content_frame,
    )
    promote_button.setObjectName(
        "pushButton_target_classification_promote"
    )

    cancel_button = QtWidgets.QPushButton(
        "Cancel",
        content_frame,
    )
    cancel_button.setObjectName(
        "pushButton_target_classification_cancel"
    )

    action_button_width = 150
    action_button_height = 30

    for button in (
        promote_button,
        cancel_button,
    ):
        button.setFixedSize(
            action_button_width,
            action_button_height,
        )

    promote_button.setDefault(True)
    promote_button.setAutoDefault(True)
    cancel_button.setAutoDefault(False)

    button_layout.addWidget(
        promote_button
    )
    button_layout.addWidget(
        cancel_button
    )

    content_layout.addLayout(
        button_layout
    )

    root_layout.addWidget(
        content_frame
    )

    loop = asyncio.get_running_loop()
    result_future = loop.create_future()

    def finish_with_selection():
        if not result_future.done():
            result_future.set_result(
                classification_combo.currentData()
            )

        dialog.accept()

    def finish_cancelled():
        if not result_future.done():
            result_future.set_result(
                None
            )

        dialog.reject()

    promote_button.clicked.connect(
        finish_with_selection
    )
    cancel_button.clicked.connect(
        finish_cancelled
    )

    dialog.rejected.connect(
        lambda: (
            None
            if result_future.done()
            else result_future.set_result(None)
        )
    )

    dialog.open()

    selected_label = await result_future

    dialog.deleteLater()

    return selected_label


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeSoiPromoteToTargetClicked(
    dashboard: QtCore.QObject
):
    """
    Promote the selected SOI into an operational Target.

    The Target links back to its source SOI for investigative evidence.
    SOI artifacts remain owned by the SOI. Only identity, classification,
    communications context, frequency, and current location are copied into
    the Target.
    """
    soi_key = getattr(
        dashboard,
        "selected_tactical_node_soi_id",
        None,
    )

    if not soi_key:
        return

    soi = dashboard.tactical_sois.get(
        soi_key
    )

    if not isinstance(soi, dict) or not soi:
        return

    soi_id = str(
        soi.get("soi_id", "")
        or ""
    ).strip()

    if not soi_id:
        dashboard.logger.warning(
            "[Tactical] Selected SOI has no soi_id."
        )
        return

    display_label = (
        await _tactical_soi_choose_target_label(
            dashboard,
            soi,
        )
    )

    if display_label is None:
        return

    identity = (
        _tactical_soi_collect_target_identity(
            soi
        )
    )

    frequency_mhz = soi.get(
        "frequency_mhz"
    )

    node_uid = str(
        soi.get("node_uid", "")
        or ""
    ).strip()

    model_label = str(
        soi.get("model_classification", "")
        or ""
    ).strip()

    database_label = str(
        soi.get("database_classification", "")
        or ""
    ).strip()

    model_confidence = (
        soi.get("model_confidence_pct")
        if soi.get("model_confidence_pct") is not None
        else soi.get("model_confidence")
    )

    target_id = f"soi-{soi_id}"

    candidates = []

    if database_label:
        candidates.append(
            {
                "source": "database",
                "label": database_label,
            }
        )

    if model_label:
        model_candidate = {
            "source": "model",
            "label": model_label,
        }

        if model_confidence not in (
            None,
            "",
        ):
            model_candidate["confidence"] = (
                model_confidence
            )

        candidates.append(
            model_candidate
        )

    location = {
        "source": "soi",
    }

    if soi.get("lat") is not None:
        location["lat"] = soi.get("lat")

    if soi.get("lon") is not None:
        location["lon"] = soi.get("lon")

    if soi.get("hae_m") is not None:
        location["hae_m"] = soi.get("hae_m")

    if (
        "lat" in location
        and "lon" in location
    ):
        location["ce_m"] = (
            soi.get("ce_m")
            or 100
        )

    patch = {
        "target_id": target_id,
        "node_uid": node_uid,
        "source_soi_id": soi_id,
        "classification": {
            "display_label": display_label,
            "candidates": candidates,
            "selected_source": "operator_review"
            if (
                display_label not in (
                    model_label,
                    database_label,
                )
            )
            else "soi",
        },
        "identity": identity,
        "location": location,
        "state": "imported",
    }

    if frequency_mhz not in (
        None,
        "",
    ):
        patch["frequency_mhz"] = (
            frequency_mhz
        )

    history_entry = {
        "event": "soi_promoted_to_target",
        "soi_id": soi_id,
        "operation_id": soi.get(
            "operation_id",
            "",
        ),
        "classification": display_label,
        "identity": dict(identity),
    }

    await dashboard.backend.tacticalPromoteSoiToTarget(
        target_id=target_id,
        patch=patch,
        history_entry=history_entry,
        artifact_id="",
    )


def get_target_geolocate_status(target: dict):
    geolocate = target.get("geolocate") or {}
    return geolocate.get("status", "") or target.get("geolocation_status", "")


def update_tactical_targets_geolocate_button_state(
    dashboard,
    target=None,
):
    button = dashboard.ui.pushButton_tactical_targets_geolocate

    if not target or target.get("_replay_only"):
        button.setText("Geolocate")
        button.setEnabled(False)
        return

    status = str(
        target.get("geolocation_status", "idle")
    ).lower()

    if status in ["starting", "running"]:
        button.setText("Stop Geolocate")
        button.setEnabled(True)
    elif status == "stopping":
        button.setText("Stopping...")
        button.setEnabled(False)
    else:
        button.setText("Geolocate")
        button.setEnabled(True)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalTargetsGeolocateClicked(dashboard: QtCore.QObject):
    target_id = getattr(dashboard, "selected_tactical_target_id", None)
    if not target_id:
        return

    target = dashboard.tactical_targets.get(target_id)
    if not target or target.get("_replay_only"):
        return

    status = get_target_geolocate_status(target)

    search_similar_targets = (
        dashboard.ui.checkBox_tactical_targets_search_similar_targets.isChecked()
    )

    if status in ["starting", "running"]:
        await dashboard.backend.tacticalTargetsGeolocateStop(
            target_id=target_id,
        )
        return

    similar_target_ids = []

    if search_similar_targets:
        # Use exactly the Targets currently visible to the operator in the
        # Targets table. Do not silently pull hidden/stale hub Targets into a
        # Search Similar session.
        table = dashboard.ui.tableWidget1_ta_targets

        for row in range(table.rowCount()):
            item = table.item(row, 0)
            if item is None:
                continue

            candidate_target_id = str(
                item.data(QtCore.Qt.UserRole)
                or ""
            ).strip()

            if (
                candidate_target_id
                and candidate_target_id
                not in similar_target_ids
            ):
                similar_target_ids.append(
                    candidate_target_id
                )

        if target_id not in similar_target_ids:
            similar_target_ids.insert(0, target_id)

    await dashboard.backend.tacticalTargetsGeolocateStart(
        target_id=target_id,
        search_similar_targets=search_similar_targets,
        preferred_node_uid=getattr(dashboard, "selected_node_uid", ""),
        similar_target_ids=similar_target_ids,
    )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeActionChanged(dashboard: QtCore.QObject):
    """
    Clears currently displayed parameter widgets whenever the
    selected action changes so stale parameters are not reused.
    """
    clear_tactical_node_action_parameters(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodePluginChanged(dashboard: QtCore.QObject):
    """
    Clears the list of actions and action parameters upon changing the plugin.
    
    :param dashboard: Description
    :type dashboard: QtCore.QObject
    """
    clear_tactical_node_action_controls(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemActionChanged(dashboard: QtCore.QObject):
    """
    Clears currently displayed parameter widgets whenever the
    selected action changes so stale parameters are not reused.
    """
    clear_tactical_ecosystem_action_parameters(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemPluginChanged(dashboard: QtCore.QObject):
    """
    Clears the list of actions and action parameters in the Ecosystem tab upon changing the plugin.
    
    :param dashboard: Description
    :type dashboard: QtCore.QObject
    """
    clear_tactical_ecosystem_action_controls(dashboard)


def _refresh_frame_style(frame):
    frame.style().unpolish(frame)
    frame.style().polish(frame)
    frame.update()


def _clickableFramePressed(frame: QtWidgets.QFrame, event: QtCore.QEvent):
    if event.button() != QtCore.Qt.LeftButton:
        return

    if frame.property("clickable") != "true":
        return

    frame.setProperty("pressed", "true")
    _refresh_frame_style(frame)


def _clickableFrameReleased(dashboard, frame: QtWidgets.QFrame, event: QtCore.QEvent, callback):
    if event.button() != QtCore.Qt.LeftButton:
        return

    frame.setProperty("pressed", "false")
    _refresh_frame_style(frame)

    if not frame.rect().contains(event.pos()):
        return

    if frame.property("clickable") != "true":
        return

    result = callback(dashboard)

    if asyncio.iscoroutine(result):
        asyncio.create_task(result)


@qasync.asyncSlot(QtCore.QObject)
async def _slotSetTacticalNodeActiveClicked(dashboard: QtCore.QObject):
    """
    Promote the currently selected Tactical node to the dashboard-selected
    Sensor Node.

    A new Dashboard-selected-node context requires a live settings response
    from the Sensor Node, so do not start selection while the node is
    disconnected.
    """
    node_uid = getattr(dashboard, "selected_tactical_node_uid", None)

    if not node_uid:
        dashboard.logger.warning("No Tactical node is selected.")
        return

    # Already selected in the Dashboard. If it later disconnects, it remains
    # selected with the last settings that were successfully acquired.
    if getattr(dashboard, "selected_node_uid", None) == node_uid:
        dashboard.logger.debug(
            "Tactical node is already the dashboard-selected node."
        )
        return

    node_state = getattr(dashboard, "node_states", {}).get(
        node_uid,
        {},
    )

    if not bool(node_state.get("connected", True)):
        dashboard.logger.info(
            f"Cannot select disconnected Tactical node as the "
            f"dashboard-selected Sensor Node: {node_uid}"
        )
        _updateTacticalNodeInfoFrameState(dashboard)
        return

    dashboard.logger.info(
        f"Setting Tactical node as active selected node: {node_uid}"
    )

    try:
        await dashboard.backend.nodeSelectIP(node_uid=node_uid)
    except TypeError:
        # Use this fallback if the backend wrapper expects the UUID positionally.
        await dashboard.backend.nodeSelectIP(node_uid)
    except Exception as e:
        dashboard.logger.error(
            f"Failed to select Tactical node through HIPRFISR: {e}"
        )
        return


def _updateTacticalNodeInfoFrameState(dashboard):
    """
    Update the Tactical selected-node info frame state.

    The frame remains available for viewing Tactical node information while a
    node is disconnected. Promoting a different Tactical node to the
    Dashboard-selected Sensor Node is only offered while that node is
    connected, because establishing that context requires a fresh settings
    response from the Sensor Node.
    """
    frame = dashboard.ui.frame5_tactical1

    tactical_node_uid = getattr(
        dashboard,
        "selected_tactical_node_uid",
        None,
    )
    active_node_uid = getattr(
        dashboard,
        "selected_node_uid",
        None,
    )

    has_tactical_node = bool(tactical_node_uid)
    is_active = (
        has_tactical_node
        and tactical_node_uid == active_node_uid
    )

    node_state = getattr(
        dashboard,
        "node_states",
        {},
    ).get(
        tactical_node_uid,
        {},
    )

    is_connected = bool(
        node_state.get(
            "connected",
            True,
        )
    )

    is_clickable = (
        has_tactical_node
        and not is_active
        and is_connected
    )

    # Keep the frame enabled whenever Tactical node information is present so
    # cached details remain visible and tooltip/hover behavior still works.
    frame.setEnabled(has_tactical_node)

    frame.setProperty(
        "active",
        "true" if is_active else "false",
    )
    frame.setProperty(
        "clickable",
        "true" if is_clickable else "false",
    )
    frame.setProperty(
        "connected",
        "true" if is_connected else "false",
    )
    frame.setProperty(
        "pressed",
        "false",
    )

    if is_clickable:
        frame.setCursor(QtCore.Qt.PointingHandCursor)
        frame.setToolTip(
            "Set this Tactical node as the dashboard-selected Sensor Node."
        )
    elif is_active and not is_connected:
        frame.unsetCursor()
        frame.setToolTip(
            "This is the dashboard-selected Sensor Node and is currently "
            "disconnected."
        )
    elif is_active:
        frame.unsetCursor()
        frame.setToolTip(
            "This is the dashboard-selected Sensor Node."
        )
    elif has_tactical_node and not is_connected:
        frame.unsetCursor()
        frame.setToolTip(
            "Reconnect this Sensor Node before selecting it as the "
            "dashboard-selected node."
        )
    else:
        frame.unsetCursor()
        frame.setToolTip(
            "Select a Tactical node pin or ecosystem row first."
        )

    _refresh_frame_style(frame)


















def get_selected_tactical_ecosystem_alert(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_ecosystem_alerts

    row = table.currentRow()
    if row < 0:
        return None

    item = table.item(row, 0)
    if item is None:
        return None

    alert_uid = item.data(QtCore.Qt.UserRole) or item.text()
    if not alert_uid:
        return None

    return dashboard.tactical_alerts.get(alert_uid)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemAlertsPlotClicked(dashboard: QtCore.QObject):
    alert = get_selected_tactical_ecosystem_alert(dashboard)
    if not alert:
        return

    plot_tactical_ecosystem_alert(dashboard, alert, zoom=False)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemAlertsPlotZoomClicked(dashboard: QtCore.QObject):
    alert = get_selected_tactical_ecosystem_alert(dashboard)
    if not alert:
        return

    plot_tactical_ecosystem_alert(dashboard, alert, zoom=True)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemAlertsRemoveClicked(dashboard: QtCore.QObject):
    alert = get_selected_tactical_ecosystem_alert(dashboard)
    if not alert:
        return

    uid = alert.get("uid") or alert.get("alert_id")
    if uid:
        dashboard.tactical_map.remove_alert_pin(uid)


def plot_tactical_ecosystem_alert(
    dashboard: QtCore.QObject,
    alert: dict,
    zoom=False,
):
    uid = alert.get("uid") or alert.get("alert_id")
    lat = alert.get("lat")
    lon = alert.get("lon")

    if not uid or lat is None or lon is None:
        return

    label = (
        alert.get("alert_text")
        or alert.get("message")
        or alert.get("summary")
        or alert.get("type")
        or uid
    )

    dashboard.tactical_map.add_alert(
        alert_id=uid,
        lat=lat,
        lon=lon,
        label=label,
    )

    if zoom:
        dashboard.tactical_map.center_on_latlon(lat, lon)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemAlertsDeleteRowClicked(
    dashboard: QtCore.QObject,
):
    table = dashboard.ui.tableWidget_tactical_ecosystem_alerts

    row = table.currentRow()
    if row < 0:
        return

    item = table.item(row, 0)
    if item is None:
        return

    uid = item.data(QtCore.Qt.UserRole) or item.text()

    if uid:
        dashboard.tactical_alerts.pop(uid, None)

        # Remove plotted pin only if present
        dashboard.tactical_map.remove_alert_pin(uid)

    table.removeRow(row)

    if table.rowCount() == 0:
        clear_tactical_ecosystem_alert_details(dashboard)
    else:
        next_row = min(row, table.rowCount() - 1)

        table.selectRow(next_row)
        table.setCurrentCell(next_row, 0)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemAlertsClearRowsClicked(
    dashboard: QtCore.QObject,
):
    dashboard.tactical_alerts.clear()

    dashboard.tactical_map.clear_alert_records()

    dashboard.ui.tableWidget_tactical_ecosystem_alerts.setRowCount(0)

    clear_tactical_ecosystem_alert_details(dashboard)


@QtCore.pyqtSlot(QtCore.QObject, QtWidgets.QTableWidgetItem)
def _slotTacticalEcosystemAlertsDoubleClicked(dashboard, item):
    if item is None:
        return

    row = item.row()
    uid_item = dashboard.ui.tableWidget_tactical_ecosystem_alerts.item(row, 0)
    if uid_item is None:
        return

    alert_uid = uid_item.data(QtCore.Qt.UserRole) or uid_item.text()
    if not alert_uid:
        return

    alert = dashboard.tactical_alerts.get(alert_uid)
    if not alert:
        return

    plot_tactical_ecosystem_alert(
        dashboard,
        alert,
        zoom=True,
    )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalEcosystemAlertsRowSelectionChanged(
    dashboard: QtCore.QObject,
):
    alert = get_selected_tactical_ecosystem_alert(
        dashboard
    )

    if not alert:
        clear_tactical_ecosystem_alert_details(
            dashboard
        )
        return

    uid = (
        alert.get("uid")
        or alert.get("alert_id")
    )

    dashboard.selected_tactical_alert_id = uid


def clear_tactical_ecosystem_alert_details(
    dashboard: QtCore.QObject,
):
    dashboard.selected_tactical_alert_id = None


def clear_tactical_node_detections(dashboard: QtCore.QObject):
    dashboard.ui.tableWidget_tactical_node_detections.setRowCount(0)
    clear_tactical_detection_details(dashboard)


def rebuild_tactical_node_detections(dashboard: QtCore.QObject, node_uid):
    clear_tactical_node_detections(dashboard)

    if not node_uid:
        return

    detections = getattr(dashboard, "tactical_detections", {}) or {}

    matching_detections = [
        detection
        for detection in detections.values()
        if detection.get("node_uid") == node_uid
    ]

    matching_detections.sort(
        key=lambda detection: str(detection.get("time", "")),
        reverse=True,
    )

    for detection in reversed(matching_detections):
        update_tactical_detection_row(dashboard, detection)


def clear_tactical_node_sois(dashboard: QtCore.QObject):
    dashboard.ui.tableWidget_tactical_node_sois.setRowCount(0)
    clear_tactical_node_soi_details(dashboard)


def rebuild_tactical_node_sois(dashboard: QtCore.QObject, node_uid):
    clear_tactical_node_sois(dashboard)

    if not node_uid:
        return

    sois = getattr(dashboard, "tactical_sois", {}) or {}

    matching_sois = [
        soi
        for soi in sois.values()
        if soi.get("node_uid") == node_uid
    ]

    matching_sois.sort(
        key=lambda soi: str(soi.get("time", "")),
        reverse=True,
    )

    for soi in reversed(matching_sois):
        update_tactical_node_soi_row(dashboard, soi)


def clear_tactical_node_artifacts(dashboard: QtCore.QObject):
    dashboard.ui.tableWidget_tactical_node_artifacts.setRowCount(0)
    clear_tactical_node_artifact_details(dashboard)


def rebuild_tactical_node_artifacts(
    dashboard: QtCore.QObject,
    node_uid,
):
    clear_tactical_node_artifacts(
        dashboard
    )

    node_uid = str(
        node_uid or ""
    ).strip()

    if not node_uid:
        return

    artifacts = getattr(
        dashboard,
        "tactical_artifacts",
        {},
    ) or {}

    matching_artifacts = [
        artifact
        for artifact in artifacts.values()
        if isinstance(artifact, dict)
        and str(
            artifact.get("source_id", "")
            or ""
        ).strip() == node_uid
    ]

    matching_artifacts.sort(
        key=lambda artifact: str(
            artifact.get("modified_at")
            or artifact.get("created_at")
            or ""
        ),
        reverse=True,
    )

    for artifact in reversed(
        matching_artifacts
    ):
        update_tactical_node_artifact_row(
            dashboard,
            artifact,
        )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeSoisDeleteRowClicked(
    dashboard: QtCore.QObject,
):
    table = dashboard.ui.tableWidget_tactical_node_sois

    row = table.currentRow()
    if row < 0:
        return

    item = table.item(row, 0)
    if item is None:
        return

    soi_key = item.data(QtCore.Qt.UserRole)

    if soi_key:
        dashboard.tactical_sois.pop(soi_key, None)

        # Remove plotted pin and persistent map overlay record.
        dashboard.tactical_map.remove_soi(soi_key)

        if getattr(dashboard, "selected_tactical_node_soi_id", None) == soi_key:
            dashboard.selected_tactical_node_soi_id = None

    table.removeRow(row)

    if table.rowCount() == 0:
        clear_tactical_node_soi_details(dashboard)
    else:
        next_row = min(row, table.rowCount() - 1)
        table.selectRow(next_row)
        table.setCurrentCell(next_row, 0)
        _slotTacticalNodeSoisRowSelectionChanged(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeSoisClearRowsClicked(
    dashboard: QtCore.QObject,
):
    node_uid = getattr(dashboard, "selected_tactical_node_uid", None)

    if not node_uid:
        dashboard.ui.tableWidget_tactical_node_sois.setRowCount(0)
        clear_tactical_node_soi_details(dashboard)
        return

    sois_to_remove = [
        soi_key
        for soi_key, soi in dashboard.tactical_sois.items()
        if soi.get("node_uid") == node_uid
    ]

    for soi_key in sois_to_remove:
        dashboard.tactical_sois.pop(soi_key, None)
        dashboard.tactical_map.remove_soi(soi_key)

    dashboard.ui.tableWidget_tactical_node_sois.setRowCount(0)
    clear_tactical_node_soi_details(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsDeleteRowClicked(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_node_targets

    selected_items = table.selectedItems()
    if not selected_items:
        return

    row = selected_items[0].row()

    id_item = table.item(row, 0)
    if id_item is None:
        return

    target_id = id_item.data(QtCore.Qt.UserRole) or id_item.text()

    # Remove plotted marker + persistent map overlay record.
    # Do not remove dashboard.tactical_targets; this is only the node shortlist.
    if target_id:
        dashboard.tactical_map.remove_target(target_id)

    table.removeRow(row)

    if getattr(dashboard, "selected_tactical_node_target_id", None) == target_id:
        dashboard.selected_tactical_node_target_id = None

    if table.rowCount() == 0:
        clear_tactical_node_target_details(dashboard)
        return

    next_row = min(row, table.rowCount() - 1)
    table.selectRow(next_row)
    table.setCurrentCell(next_row, 0)
    _slotTacticalNodeTargetsRowSelectionChanged(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsClearRowsClicked(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_node_targets

    target_ids = []

    for row in range(table.rowCount()):
        id_item = table.item(row, 0)

        if id_item is None:
            continue

        target_id = id_item.data(QtCore.Qt.UserRole) or id_item.text()

        if target_id:
            target_ids.append(target_id)

    for target_id in target_ids:
        dashboard.tactical_map.remove_target(target_id)

    table.setRowCount(0)
    dashboard.selected_tactical_node_target_id = None
    clear_tactical_node_target_details(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeTargetsKeepSelectedClicked(dashboard: QtCore.QObject):
    table = dashboard.ui.tableWidget_tactical_node_targets

    selected_items = table.selectedItems()
    if not selected_items:
        return

    selected_row = selected_items[0].row()

    selected_item = table.item(selected_row, 0)
    if selected_item is None:
        return

    selected_target_id = (
        selected_item.data(QtCore.Qt.UserRole)
        or selected_item.text()
    )

    if not selected_target_id:
        return

    # Remove all non-selected target pins/records from the map overlay.
    for row in range(table.rowCount()):
        if row == selected_row:
            continue

        id_item = table.item(row, 0)

        if id_item is None:
            continue

        target_id = id_item.data(QtCore.Qt.UserRole) or id_item.text()

        if target_id:
            dashboard.tactical_map.remove_target(target_id)

    # Remove all non-selected rows from bottom to top so row indexes stay valid.
    for row in range(table.rowCount() - 1, -1, -1):
        if row != selected_row:
            table.removeRow(row)

    dashboard.selected_tactical_node_target_id = selected_target_id

    table.selectRow(0)
    table.setCurrentCell(0, 0)
    _slotTacticalNodeTargetsRowSelectionChanged(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeArtifactsDeleteRowClicked(
    dashboard: QtCore.QObject,
):
    """
    Removes the selected artifact row from the Dashboard local cache/view.

    This does not delete artifact files and does not remove the artifact
    from HIPRFISR's artifact tracker.
    """
    table = dashboard.ui.tableWidget_tactical_node_artifacts

    selected_items = table.selectedItems()
    if not selected_items:
        return

    row = selected_items[0].row()

    item = table.item(row, 0)
    if item is None:
        return

    artifact_id = item.data(QtCore.Qt.UserRole)

    if artifact_id:
        dashboard.tactical_artifacts.pop(artifact_id, None)

    table.removeRow(row)

    if getattr(dashboard, "selected_tactical_node_artifact_id", None) == artifact_id:
        dashboard.selected_tactical_node_artifact_id = None

    if table.rowCount() == 0:
        clear_tactical_node_artifact_details(dashboard)
        return

    next_row = min(row, table.rowCount() - 1)
    table.selectRow(next_row)
    table.setCurrentCell(next_row, 0)
    _slotTacticalNodeArtifactsRowSelectionChanged(dashboard)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalNodeArtifactsClearRowsClicked(
    dashboard: QtCore.QObject,
):
    """
    Clears visible selected-node artifact rows from the Dashboard local cache/view.

    This does not delete artifact files and does not clear HIPRFISR's artifact
    tracker. Refresh will reload known artifacts from the hub registry.
    """
    table = dashboard.ui.tableWidget_tactical_node_artifacts

    artifact_ids = []

    for row in range(table.rowCount()):
        item = table.item(row, 0)

        if item is None:
            continue

        artifact_id = item.data(QtCore.Qt.UserRole)

        if artifact_id:
            artifact_ids.append(artifact_id)

    for artifact_id in artifact_ids:
        dashboard.tactical_artifacts.pop(artifact_id, None)

    table.setRowCount(0)
    clear_tactical_node_artifact_details(dashboard)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeSoisRefreshClicked(
    dashboard: QtCore.QObject,
):
    """
    Requests the authoritative SOI set for the selected Tactical node.
    """
    node_uid = str(
        getattr(dashboard, "selected_tactical_node_uid", "")
        or ""
    ).strip()

    if not node_uid:
        dashboard.logger.warning(
            "[Tactical] No node selected for SOI refresh."
        )
        return

    refresh_button = getattr(
        dashboard.ui,
        "pushButton_tactical_node_sois_refresh",
        None,
    )

    if refresh_button is not None:
        refresh_button.setEnabled(False)

    try:
        await dashboard.backend.tacticalNodeSoisRefresh(
            node_uid
        )
    except Exception as error:
        dashboard.logger.error(
            f"[Tactical] Failed requesting SOI refresh: {error}"
        )
    finally:
        if refresh_button is not None:
            refresh_button.setEnabled(True)


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeArtifactsRefreshClicked(
    dashboard: QtCore.QObject,
):
    """
    Requests artifact metadata for the selected Tactical node from HIPRFISR.
    """
    node_uid = getattr(
        dashboard,
        "selected_tactical_node_uid",
        None,
    )

    if not node_uid:
        dashboard.logger.warning(
            "[Tactical] No node selected for artifact refresh."
        )
        return

    try:
        await dashboard.backend.tacticalNodeArtifactsRefresh(node_uid)
    except Exception as e:
        dashboard.logger.error(
            f"[Tactical] Failed requesting artifact refresh: {e}"
        )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeArtifactsDownloadClicked(
    dashboard: QtCore.QObject,
):
    """
    Open the verified Dashboard-cached artifact when available.

    Otherwise request the same shared multi-file artifact transfer used by the
    Conditioner tab.
    """
    artifact_id = str(
        getattr(
            dashboard,
            "selected_tactical_node_artifact_id",
            "",
        )
        or ""
    ).strip()

    if not artifact_id:
        return

    controller = (
        dashboard.backend
        .artifact_transfer_controller
    )

    local_path = controller.get_local_path(
        artifact_id
    )

    if local_path:
        folder_path = (
            local_path
            if os.path.isdir(local_path)
            else os.path.dirname(local_path)
        )

        if folder_path and os.path.isdir(folder_path):
            subprocess.Popen(
                [
                    "xdg-open",
                    folder_path,
                ]
            )
        return

    try:
        await (
            dashboard.backend
            .requestDashboardArtifactDownload(
                artifact_id,
                open_when_complete=True,
            )
        )

    except Exception as exc:
        dashboard.logger.error(
            "[Tactical] Artifact download request failed: %s",
            exc,
        )

        dashboard.statusBar().showMessage(
            f"Artifact download request failed: {exc}",
            5000,
        )


def initialize_tactical_node_artifact_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Adds local table-management actions to the artifact table.

    Delete Row and Clear Rows only remove metadata from the current Dashboard
    view/cache. They do not delete files from the Sensor Node or HIPRFISR.
    """
    table = dashboard.ui.tableWidget_tactical_node_artifacts

    table.setContextMenuPolicy(
        QtCore.Qt.CustomContextMenu
    )

    table.customContextMenuRequested.connect(
        lambda position: _showTacticalNodeArtifactsContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalNodeArtifactsContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    """
    Selects the right-clicked artifact row and shows local table-management
    actions.

    Delete Row and Clear Rows only remove records from the current Dashboard
    view/cache. They do not delete files from the Sensor Node or HIPRFISR.
    """
    table = dashboard.ui.tableWidget_tactical_node_artifacts
    clicked_item = table.itemAt(position)

    if clicked_item is not None:
        table.selectRow(clicked_item.row())
        table.setCurrentCell(
            clicked_item.row(),
            clicked_item.column(),
        )

        _slotTacticalNodeArtifactsRowSelectionChanged(
            dashboard
        )

    artifact_id = getattr(
        dashboard,
        "selected_tactical_node_artifact_id",
        None,
    )

    has_artifact = bool(artifact_id)
    has_rows = table.rowCount() > 0

    menu = QtWidgets.QMenu(table)

    action_delete = menu.addAction("Delete Row")
    action_clear = menu.addAction("Clear Rows")

    action_delete.setEnabled(has_artifact)
    action_clear.setEnabled(has_rows)

    selected_action = menu.exec_(
        table.viewport().mapToGlobal(position)
    )

    if selected_action == action_delete:
        _slotTacticalNodeArtifactsDeleteRowClicked(
            dashboard
        )
    elif selected_action == action_clear:
        _slotTacticalNodeArtifactsClearRowsClicked(
            dashboard
        )


def initialize_tactical_node_target_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Moves secondary Node Targets actions into the table context menu.

    Refresh Targets and Query Actions remain visible below the details panel.
    """
    table = dashboard.ui.tableWidget_tactical_node_targets

    table.setContextMenuPolicy(
        QtCore.Qt.CustomContextMenu
    )

    table.customContextMenuRequested.connect(
        lambda position: _showTacticalNodeTargetsContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalNodeTargetsContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    """
    Selects the right-clicked row and shows Node Targets row actions.
    """
    table = dashboard.ui.tableWidget_tactical_node_targets
    clicked_item = table.itemAt(position)

    if clicked_item is not None:
        table.selectRow(clicked_item.row())
        table.setCurrentCell(
            clicked_item.row(),
            clicked_item.column(),
        )

        _slotTacticalNodeTargetsRowSelectionChanged(
            dashboard
        )

    target_id = getattr(
        dashboard,
        "selected_tactical_node_target_id",
        None,
    )

    target = (
        dashboard.tactical_targets.get(target_id)
        if target_id
        else None
    )

    has_target = (
        isinstance(target, dict)
        and bool(target)
    )

    has_rows = table.rowCount() > 0

    menu = QtWidgets.QMenu(table)

    action_more_details = menu.addAction(
        "More Details"
    )

    action_keep_selected = menu.addAction(
        "Keep Selected"
    )

    menu.addSeparator()

    action_plot = menu.addAction(
        "Plot"
    )

    action_plot_zoom = menu.addAction(
        "Plot + Zoom"
    )

    action_remove = menu.addAction(
        "Remove from Map"
    )

    menu.addSeparator()

    action_delete = menu.addAction(
        "Delete Row"
    )

    action_clear = menu.addAction(
        "Clear Rows"
    )

    action_more_details.setEnabled(has_target)
    action_keep_selected.setEnabled(has_target)
    action_plot.setEnabled(has_target)
    action_plot_zoom.setEnabled(has_target)
    action_remove.setEnabled(has_target)
    action_delete.setEnabled(has_target)
    action_clear.setEnabled(has_rows)

    selected_action = menu.exec_(
        table.viewport().mapToGlobal(position)
    )

    if selected_action == action_more_details:
        _slotTacticalNodeTargetsMoreDetailsClicked(
            dashboard
        )

    elif selected_action == action_keep_selected:
        _slotTacticalNodeTargetsKeepSelectedClicked(
            dashboard
        )

    elif selected_action == action_plot:
        _slotTacticalNodeTargetsPlotClicked(
            dashboard
        )

    elif selected_action == action_plot_zoom:
        _slotTacticalNodeTargetsPlotZoomClicked(
            dashboard
        )

    elif selected_action == action_remove:
        _slotTacticalNodeTargetsRemoveClicked(
            dashboard
        )

    elif selected_action == action_delete:
        _slotTacticalNodeTargetsDeleteRowClicked(
            dashboard
        )

    elif selected_action == action_clear:
        _slotTacticalNodeTargetsClearRowsClicked(
            dashboard
        )


def initialize_tactical_node_soi_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Moves secondary selected-node SOI actions into the SOI table context
    menu while leaving Download Evidence and Promote to Target visible.
    """
    table = dashboard.ui.tableWidget_tactical_node_sois

    table.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
    table.customContextMenuRequested.connect(
        lambda position: _showTacticalNodeSoisContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalNodeSoisContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    """
    Shows SOI map, refresh, and table-management actions. Right-clicking a
    row selects it before the menu opens.
    """
    table = dashboard.ui.tableWidget_tactical_node_sois
    clicked_item = table.itemAt(position)

    if clicked_item is not None:
        table.selectRow(clicked_item.row())
        table.setCurrentCell(
            clicked_item.row(),
            clicked_item.column(),
        )

    soi_key = getattr(
        dashboard,
        "selected_tactical_node_soi_id",
        None,
    )
    soi = (
        dashboard.tactical_sois.get(soi_key)
        if soi_key
        else None
    )

    has_soi = isinstance(soi, dict) and bool(soi)
    has_rows = table.rowCount() > 0
    has_node = bool(
        str(
            getattr(
                dashboard,
                "selected_tactical_node_uid",
                "",
            )
            or ""
        ).strip()
    )

    menu = QtWidgets.QMenu(table)

    action_refresh = menu.addAction("Refresh")

    menu.addSeparator()

    action_plot = menu.addAction("Plot")
    action_plot_zoom = menu.addAction("Plot + Zoom")
    action_remove = menu.addAction("Remove from Map")

    menu.addSeparator()

    action_delete = menu.addAction("Delete Row")
    action_clear = menu.addAction("Clear Rows")

    action_refresh.setEnabled(has_node)
    action_plot.setEnabled(has_soi)
    action_plot_zoom.setEnabled(has_soi)
    action_remove.setEnabled(has_soi)
    action_delete.setEnabled(has_soi)
    action_clear.setEnabled(has_rows)

    chosen_action = menu.exec_(
        table.viewport().mapToGlobal(position)
    )

    if chosen_action == action_refresh:
        _slotTacticalNodeSoisRefreshClicked(dashboard)
    elif chosen_action == action_plot:
        _slotTacticalNodeSoisPlotClicked(dashboard)
    elif chosen_action == action_plot_zoom:
        _slotTacticalNodeSoisPlotZoomClicked(dashboard)
    elif chosen_action == action_remove:
        _slotTacticalNodeSoisRemoveClicked(dashboard)
    elif chosen_action == action_delete:
        _slotTacticalNodeSoisDeleteRowClicked(dashboard)
    elif chosen_action == action_clear:
        _slotTacticalNodeSoisClearRowsClicked(dashboard)


def initialize_tactical_node_detection_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Adds secondary selected-node detection actions to the detections table
    context menu while leaving promotion actions visible in the details panel.
    """
    table = dashboard.ui.tableWidget_tactical_node_detections

    table.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
    table.customContextMenuRequested.connect(
        lambda position: _showTacticalNodeDetectionsContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalNodeDetectionsContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    """
    Shows row and table management actions for the selected-node detections
    table. Right-clicking a row selects that row before opening the menu.
    """
    table = dashboard.ui.tableWidget_tactical_node_detections
    clicked_item = table.itemAt(position)

    if clicked_item is not None:
        table.selectRow(clicked_item.row())
        table.setCurrentCell(clicked_item.row(), clicked_item.column())

    detection = get_selected_tactical_node_detection(dashboard)
    has_detection = detection is not None
    has_rows = table.rowCount() > 0

    menu = QtWidgets.QMenu(table)

    action_plot = menu.addAction("Plot")
    action_plot_zoom = menu.addAction("Plot + Zoom")
    action_plot_all = menu.addAction("Plot All")
    action_remove = menu.addAction("Remove from Map")

    menu.addSeparator()

    action_delete = menu.addAction("Delete Row")
    action_clear = menu.addAction("Clear Rows")

    action_plot.setEnabled(has_detection)
    action_plot_zoom.setEnabled(has_detection)
    action_plot_all.setEnabled(has_rows)
    action_remove.setEnabled(has_detection)
    action_delete.setEnabled(has_detection)
    action_clear.setEnabled(has_rows)

    chosen_action = menu.exec_(table.viewport().mapToGlobal(position))

    if chosen_action == action_plot:
        _slotTacticalNodeDetectionsPlotClicked(dashboard)
    elif chosen_action == action_plot_zoom:
        _slotTacticalNodeDetectionsPlotZoomClicked(dashboard)
    elif chosen_action == action_plot_all:
        _slotTacticalNodeDetectionsPlotAllClicked(dashboard)
    elif chosen_action == action_remove:
        _slotTacticalNodeDetectionsRemoveClicked(dashboard)
    elif chosen_action == action_delete:
        _slotTacticalNodeDetectionsDeleteRowClicked(dashboard)
    elif chosen_action == action_clear:
        _slotTacticalNodeDetectionsClearRowsClicked(dashboard)


def initialize_tactical_targets_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Moves secondary global Target actions into the Target List context menu.

    Refresh Targets, geolocation controls, and Query Actions remain visible.
    """
    table = dashboard.ui.tableWidget_tactical_targets

    table.setContextMenuPolicy(
        QtCore.Qt.CustomContextMenu
    )

    table.customContextMenuRequested.connect(
        lambda position: _showTacticalTargetsContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalTargetsContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    """
    Selects the right-clicked Target row before showing row and map actions.
    """
    table = dashboard.ui.tableWidget_tactical_targets
    clicked_item = table.itemAt(position)

    if clicked_item is not None:
        table.selectRow(clicked_item.row())
        table.setCurrentCell(
            clicked_item.row(),
            clicked_item.column(),
        )

    target_id = getattr(
        dashboard,
        "selected_tactical_target_id",
        None,
    )

    target = (
        dashboard.tactical_targets.get(target_id)
        if target_id
        else None
    )

    has_selection = bool(target)
    has_rows = table.rowCount() > 0

    has_location = False

    if target:
        lat = target.get("lat")
        lon = target.get("lon")

        if (
            lat not in [None, "", "None"]
            and lon not in [None, "", "None"]
        ):
            try:
                float(lat)
                float(lon)
                has_location = True
            except Exception:
                has_location = False

    menu = QtWidgets.QMenu(table)

    action_plot = menu.addAction("Plot")
    action_plot_zoom = menu.addAction("Plot + Zoom")
    action_remove_pin = menu.addAction("Remove Pin")

    action_plot.setEnabled(
        has_selection and has_location
    )
    action_plot_zoom.setEnabled(
        has_selection and has_location
    )
    action_remove_pin.setEnabled(
        has_selection
    )

    menu.addSeparator()

    action_plot_all = menu.addAction("Plot All")
    action_plot_all.setEnabled(has_rows)

    menu.addSeparator()

    action_delete_row = menu.addAction("Delete Row")
    action_clear_rows = menu.addAction("Clear Rows")

    action_delete_row.setEnabled(has_selection)
    action_clear_rows.setEnabled(has_rows)

    selected_action = menu.exec_(
        table.viewport().mapToGlobal(position)
    )

    if selected_action == action_plot:
        _slotTacticalTargetsPlotClicked(dashboard)

    elif selected_action == action_plot_zoom:
        _slotTacticalTargetsPlotZoomClicked(dashboard)

    elif selected_action == action_remove_pin:
        _slotTacticalTargetsRemovePinClicked(dashboard)

    elif selected_action == action_plot_all:
        _slotTacticalTargetsPlotAllClicked(dashboard)

    elif selected_action == action_delete_row:
        _slotTacticalTargetsDeleteRowClicked(dashboard)

    elif selected_action == action_clear_rows:
        _slotTacticalTargetsClearRowsClicked(dashboard)


def initialize_tactical_targets_details_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Adds Full Details, Copy, and Select All to the dynamic Target details label.
    """
    label = dashboard.ui.label2_tactical_targets_details

    label.setContextMenuPolicy(
        QtCore.Qt.CustomContextMenu
    )

    label.customContextMenuRequested.connect(
        lambda position: _showTacticalTargetsDetailsContextMenu(
            dashboard,
            position,
        )
    )


def _openTacticalTargetSourceSoi(
    dashboard: QtCore.QObject,
    target: dict,
):
    """
    Navigate from the selected global Target to its originating SOI.

    The SOI must already exist in the Dashboard's authoritative SOI cache.
    The helper switches to the correct node and selects the matching SOI row.
    """
    source_soi_id = str(
        target.get(
            "source_soi_id",
            "",
        )
        or ""
    ).strip()

    if not source_soi_id:
        dashboard.statusBar().showMessage(
            "The selected Target does not reference a source SOI.",
            5000,
        )
        return

    matching_key = None
    matching_soi = None

    for (
        soi_key,
        soi,
    ) in (
        getattr(
            dashboard,
            "tactical_sois",
            {},
        )
        or {}
    ).items():
        if not isinstance(
            soi,
            dict,
        ):
            continue

        candidate_ids = {
            str(
                soi_key or ""
            ).strip(),
            str(
                soi.get(
                    "soi_id",
                    "",
                )
                or ""
            ).strip(),
            str(
                soi.get(
                    "uid",
                    "",
                )
                or ""
            ).strip(),
        }

        if (
            source_soi_id
            in candidate_ids
        ):
            matching_key = (
                soi_key
            )
            matching_soi = soi
            break

    if (
        matching_key is None
        or matching_soi is None
    ):
        dashboard.statusBar().showMessage(
            (
                "Source SOI is not currently loaded. "
                "Refresh the originating node's SOIs first."
            ),
            6000,
        )
        return

    node_uid = str(
        matching_soi.get(
            "node_uid",
            "",
        )
        or ""
    ).strip()

    if (
        node_uid
        and node_uid
        != str(
            getattr(
                dashboard,
                "selected_tactical_node_uid",
                "",
            )
            or ""
        ).strip()
    ):
        dashboard.selected_tactical_node_uid = (
            node_uid
        )

        rebuild_tactical_node_sois(
            dashboard,
            node_uid,
        )

    dashboard.ui.tabWidget_tactical.setCurrentIndex(
        0
    )

    node_tabs = getattr(
        dashboard.ui,
        "tabWidget_tactical_node",
        None,
    )

    if node_tabs is not None:
        for tab_index in range(
            node_tabs.count()
        ):
            tab_text = str(
                node_tabs.tabText(
                    tab_index
                )
                or ""
            ).strip().lower()

            if tab_text == "sois":
                node_tabs.setCurrentIndex(
                    tab_index
                )
                break

    table = (
        dashboard.ui
        .tableWidget_tactical_node_sois
    )

    for row in range(
        table.rowCount()
    ):
        item = table.item(
            row,
            0,
        )

        if item is None:
            continue

        row_key = (
            item.data(
                QtCore.Qt.UserRole
            )
        )

        if row_key != matching_key:
            continue

        table.blockSignals(True)
        table.selectRow(row)
        table.setCurrentCell(
            row,
            0,
        )
        table.blockSignals(False)

        dashboard.selected_tactical_node_soi_id = (
            matching_key
        )

        _slotTacticalNodeSoisRowSelectionChanged(
            dashboard
        )

        table.scrollToItem(
            item
        )
        return

    dashboard.statusBar().showMessage(
        "Source SOI is loaded but was not found in the visible SOI table.",
        5000,
    )


async def _downloadTacticalTargetData(
    dashboard: QtCore.QObject,
    target: dict,
):
    """
    Download missing Target-owned artifacts, rebuild a fresh Target folder,
    and open it without changing Tactical tabs.
    """
    from fissure.Dashboard.TargetDataController import (
        build_target_data_folder,
        collect_target_artifact_ids,
    )

    artifact_ids = (
        collect_target_artifact_ids(
            target
        )
    )

    dashboard.statusBar().showMessage(
        (
            f"Preparing Target data with "
            f"{len(artifact_ids)} artifact"
            f"{'' if len(artifact_ids) == 1 else 's'}..."
        ),
        5000,
    )

    try:
        target_path = (
            await build_target_data_folder(
                dashboard,
                target,
            )
        )

        dashboard.logger.info(
            "[Tactical] Target data folder rebuilt: "
            f"target_id={target.get('target_id', '')} "
            f"artifact_count={len(artifact_ids)} "
            f"path={target_path}"
        )

        dashboard.statusBar().showMessage(
            "Target data folder prepared.",
            5000,
        )

        _updateTacticalTargetsDownloadDataButton(
            dashboard,
            target,
        )

        return target_path

    except Exception as exc:
        dashboard.logger.error(
            "[Tactical] Target data preparation failed: "
            f"{exc}"
        )

        QtWidgets.QMessageBox.warning(
            dashboard,
            "Target Data",
            (
                "Unable to prepare the Target data folder.\n\n"
                f"{exc}"
            ),
        )

        _updateTacticalTargetsDownloadDataButton(
            dashboard,
            target,
        )

        return ""
    

@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalTargetsDetailsContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    """
    Show presentation and source-SOI actions for the selected global Target.

    Target data download is exposed through the visible
    pushButton_tactical_targets_download_data button.
    """
    label = (
        dashboard.ui
        .label2_tactical_targets_details
    )

    target_id = getattr(
        dashboard,
        "selected_tactical_target_id",
        None,
    )

    target = (
        dashboard.tactical_targets.get(
            target_id
        )
        if target_id
        else None
    )

    has_target = bool(
        isinstance(
            target,
            dict,
        )
        and target
    )

    source_soi_id = (
        str(
            target.get(
                "source_soi_id",
                "",
            )
            or ""
        ).strip()
        if has_target
        else ""
    )

    menu = QtWidgets.QMenu(
        label
    )

    action_full_details = (
        menu.addAction(
            "Full Details"
        )
    )
    action_full_details.setCheckable(
        True
    )
    action_full_details.setChecked(
        bool(
            getattr(
                dashboard,
                "tactical_targets_full_details",
                False,
            )
        )
    )
    action_full_details.setEnabled(
        has_target
    )

    menu.addSeparator()

    action_open_source_soi = (
        menu.addAction(
            "Open Source SOI"
        )
    )
    action_open_source_soi.setEnabled(
        bool(
            has_target
            and source_soi_id
        )
    )

    menu.addSeparator()

    action_copy = menu.addAction(
        "Copy"
    )
    action_select_all = (
        menu.addAction(
            "Select All"
        )
    )

    has_text = bool(
        label.text().strip()
    )
    has_selection = bool(
        label.hasSelectedText()
    )

    action_copy.setEnabled(
        has_selection
    )
    action_select_all.setEnabled(
        has_text
    )

    selected_action = menu.exec_(
        label.mapToGlobal(
            position
        )
    )

    if (
        selected_action
        == action_full_details
    ):
        dashboard.tactical_targets_full_details = (
            action_full_details.isChecked()
        )

        if has_target:
            populate_tactical_targets_details(
                dashboard,
                target,
            )

    elif (
        selected_action
        == action_open_source_soi
    ):
        _openTacticalTargetSourceSoi(
            dashboard,
            target,
        )

    elif (
        selected_action
        == action_copy
    ):
        selected_text = (
            label.selectedText()
        )

        if selected_text:
            (
                QtWidgets.QApplication
                .clipboard()
                .setText(
                    selected_text
                )
            )

    elif (
        selected_action
        == action_select_all
    ):
        label.setSelection(
            0,
            len(
                label.text()
            ),
        )


def populate_tactical_targets_details(
    dashboard: QtCore.QObject,
    target: dict,
):
    """
    Display a concise global Target summary or the complete structured Target.

    This renderer is only for Tactical > Targets. The selected-node Target
    panel remains a fixed compact operational summary.

    Target-owned artifacts and operation history are cumulative. Investigative
    SOI evidence remains linked through source_soi_id instead of being copied
    into the Target.
    """
    hidden_keys = {
        "raw_xml",
        "cot_xml",
        "xml",
        "raw_message",
        "raw_payload",
    }

    def is_empty(value):
        if value is None:
            return True

        if isinstance(value, str):
            return value.strip() in {
                "",
                "None",
                "null",
            }

        if isinstance(
            value,
            (
                dict,
                list,
                tuple,
                set,
            ),
        ):
            return len(value) == 0

        return False

    def make_label(key):
        return (
            str(key)
            .replace("_", " ")
            .strip()
            .title()
        )

    def field_label_html(label):
        return (
            "<span style='font-weight:500;'>"
            f"{html.escape(str(label))}:"
            "</span>"
        )

    def section_header_html(label):
        return (
            "<span style='font-weight:700;'>"
            f"{html.escape(str(label))}"
            "</span>"
        )

    def format_scalar(key, value):
        normalized_key = str(
            key
        ).strip().lower()

        if normalized_key in {
            "updated",
            "updated_at",
            "created_time",
            "last_update_time",
            "time",
            "timestamp",
            "last_observation_time",
        }:
            formatted_time = (
                format_detection_time(
                    value
                )
            )

            if formatted_time:
                return formatted_time

        if normalized_key in {
            "target_frequency_mhz",
            "frequency_mhz",
        }:
            try:
                return (
                    f"{float(value):.3f} MHz"
                )
            except Exception:
                pass

        if normalized_key == "frequency_hz":
            try:
                return (
                    f"{float(value) / 1e6:.3f} MHz"
                )
            except Exception:
                pass

        if normalized_key in {
            "rssi",
            "rssi_dbm",
            "power",
            "power_dbm",
        }:
            try:
                return (
                    f"{float(value):.1f} dBm"
                )
            except Exception:
                pass

        if normalized_key in {
            "ce",
            "ce_m",
            "hae",
            "hae_m",
        }:
            try:
                return (
                    f"{float(value):.1f} m"
                )
            except Exception:
                pass

        if isinstance(value, bool):
            return (
                "Yes"
                if value
                else "No"
            )

        return str(value)

    def build_location_value(record):
        lat = (
            record.get("lat")
            if record.get("lat")
            not in [None, "", "None"]
            else record.get("latitude")
        )

        lon = (
            record.get("lon")
            if record.get("lon")
            not in [None, "", "None"]
            else record.get("longitude")
        )

        location_block = (
            record.get("location")
        )

        if (
            (
                lat in [None, "", "None"]
                or lon in [None, "", "None"]
            )
            and isinstance(
                location_block,
                dict,
            )
        ):
            lat = location_block.get(
                "lat"
            )
            lon = location_block.get(
                "lon"
            )

        if (
            lat in [None, "", "None"]
            or lon in [None, "", "None"]
        ):
            return ""

        try:
            location = (
                f"{float(lat):.6f}, "
                f"{float(lon):.6f}"
            )
        except Exception:
            location = (
                f"{lat}, {lon}"
            )

        ce_m = (
            record.get("ce_m")
            if record.get("ce_m")
            not in [None, "", "None"]
            else record.get("ce")
        )

        if (
            ce_m in [None, "", "None"]
            and isinstance(
                location_block,
                dict,
            )
        ):
            ce_m = location_block.get(
                "ce_m"
            )

        if ce_m not in [
            None,
            "",
            "None",
        ]:
            try:
                location += (
                    f"  CE {float(ce_m):.1f} m"
                )
            except Exception:
                location += (
                    f"  CE {ce_m} m"
                )

        return location

    def append_value(
        lines,
        key,
        value,
        depth=0,
        display_label=None,
    ):
        normalized_key = (
            str(key)
            .strip()
            .lower()
        )

        if (
            normalized_key in hidden_keys
            or is_empty(value)
        ):
            return

        label = (
            display_label
            or make_label(key)
        )

        indent = (
            "&nbsp;"
            * (depth * 4)
        )

        if isinstance(value, dict):
            lines.append(
                f"{indent}"
                f"{field_label_html(label)}"
            )

            for (
                nested_key,
                nested_value,
            ) in value.items():
                append_value(
                    lines,
                    nested_key,
                    nested_value,
                    depth + 1,
                )

            return

        if isinstance(
            value,
            (
                list,
                tuple,
                set,
            ),
        ):
            values = list(value)

            if not values:
                return

            lines.append(
                f"{indent}"
                f"{field_label_html(label)}"
            )

            for index, item in enumerate(
                values,
                start=1,
            ):
                if is_empty(item):
                    continue

                child_indent = (
                    "&nbsp;"
                    * ((depth + 1) * 4)
                )

                if isinstance(item, dict):
                    lines.append(
                        f"{child_indent}"
                        "<span style='font-weight:600;'>"
                        f"{index}."
                        "</span>"
                    )

                    for (
                        nested_key,
                        nested_value,
                    ) in item.items():
                        append_value(
                            lines,
                            nested_key,
                            nested_value,
                            depth + 2,
                        )
                else:
                    lines.append(
                        f"{child_indent}"
                        f"{html.escape(str(item))}"
                    )

            return

        display_value = format_scalar(
            normalized_key,
            value,
        )

        lines.append(
            f"{indent}"
            f"{field_label_html(label)} "
            f"{html.escape(display_value)}"
        )

    def append_section(
        lines,
        title,
        value,
        key_name=None,
    ):
        if is_empty(value):
            return

        if lines:
            lines.append("<br>")

        lines.append(
            section_header_html(title)
        )

        if isinstance(value, dict):
            for key, child_value in (
                value.items()
            ):
                append_value(
                    lines,
                    key,
                    child_value,
                    depth=1,
                )
        elif isinstance(
            value,
            (
                list,
                tuple,
                set,
            ),
        ):
            append_value(
                lines,
                key_name or title,
                value,
                depth=1,
                display_label=title,
            )
        else:
            append_value(
                lines,
                key_name or title,
                value,
                depth=1,
                display_label=title,
            )

    classification = (
        target.get("classification")
        if isinstance(
            target.get(
                "classification"
            ),
            dict,
        )
        else {}
    )

    identity = (
        target.get("identity")
        if isinstance(
            target.get("identity"),
            dict,
        )
        else {}
    )

    artifact_ids = (
        target.get("artifact_ids")
        if isinstance(
            target.get(
                "artifact_ids"
            ),
            list,
        )
        else []
    )

    artifact_links = (
        target.get("artifact_links")
        if isinstance(
            target.get(
                "artifact_links"
            ),
            list,
        )
        else []
    )

    history = (
        target.get("history")
        if isinstance(
            target.get("history"),
            list,
        )
        else []
    )

    latest_artifact_id = str(
        target.get("artifact_id", "")
        or ""
    ).strip()

    if (
        latest_artifact_id
        and latest_artifact_id
        not in artifact_ids
    ):
        artifact_ids = (
            list(artifact_ids)
            + [latest_artifact_id]
        )

    target_id = (
        target.get("target_id")
        or target.get("uid")
        or target.get("id")
    )

    display_label = (
        target.get("type")
        or target.get("display_label")
        or target.get("target_label")
        or classification.get(
            "display_label"
        )
        or target.get("name")
    )

    state = (
        target.get("state")
        or target.get("target_state")
        or target.get("status")
    )

    geolocation_status = (
        target.get(
            "geolocation_status"
        )
        or target.get(
            "geolocate_status"
        )
    )

    geolocate_block = (
        target.get("geolocate")
    )

    if (
        is_empty(geolocation_status)
        and isinstance(
            geolocate_block,
            dict,
        )
    ):
        geolocation_status = (
            geolocate_block.get(
                "status"
            )
        )

    frequency = (
        target.get(
            "target_frequency_mhz"
        )
        if not is_empty(
            target.get(
                "target_frequency_mhz"
            )
        )
        else target.get(
            "frequency_mhz"
        )
    )

    source_soi_id = target.get(
        "source_soi_id"
    )

    node_id = (
        target.get("node_uid")
        or target.get("node_id")
    )

    updated = (
        target.get("updated")
        or target.get(
            "last_update_time"
        )
        or target.get("updated_at")
        or target.get("time")
        or target.get("timestamp")
    )

    location_text = (
        build_location_value(
            target
        )
    )

    lines = []

    full_details = bool(
        getattr(
            dashboard,
            "tactical_targets_full_details",
            False,
        )
    )

    if not full_details:
        summary_fields = (
            (
                "Target ID",
                "target_id",
                target_id,
            ),
            (
                "Display Label",
                "display_label",
                display_label,
            ),
            (
                "State",
                "state",
                state,
            ),
            (
                "Geolocation",
                "geolocation_status",
                geolocation_status,
            ),
            (
                "Source SOI",
                "source_soi_id",
                source_soi_id,
            ),
            (
                "Location",
                "location",
                location_text,
            ),
            (
                "Frequency",
                "frequency_mhz",
                frequency,
            ),
            (
                "Node ID",
                "node_uid",
                node_id,
            ),
        )

        for (
            label,
            key,
            value,
        ) in summary_fields:
            if is_empty(value):
                continue

            display_value = (
                str(value)
                if key == "location"
                else format_scalar(
                    key,
                    value,
                )
            )

            lines.append(
                f"{field_label_html(label)} "
                f"{html.escape(display_value)}"
            )

        if identity:
            useful_identity_keys = (
                "protocol",
                "protocol_name",
                "subtype",
                "protocol_subtype",
                "channel",
                "channel_number",
                "channel_name",
                "callsign",
                "device_name",
                "device_id",
                "serial",
                "serial_number",
                "mac",
                "mac_address",
                "bssid",
                "ssid",
                "ip",
                "ip_address",
                "hostname",
                "talkgroup",
                "talkgroup_id",
                "network",
                "network_id",
                "communicates_with",
            )

            compact_identity = []

            for key in useful_identity_keys:
                value = identity.get(key)

                if is_empty(value):
                    continue

                compact_identity.append(
                    (
                        make_label(key),
                        value,
                    )
                )

                if len(
                    compact_identity
                ) >= 6:
                    break

            if compact_identity:
                lines.append("<br>")
                lines.append(
                    section_header_html(
                        "Identity"
                    )
                )

                for label, value in (
                    compact_identity
                ):
                    lines.append(
                        "&nbsp;&nbsp;&nbsp;&nbsp;"
                        f"{field_label_html(label)} "
                        f"{html.escape(str(value))}"
                    )

        lines.append(
            f"{field_label_html('Target Artifacts')} "
            f"{len(artifact_ids)}"
        )

        lines.append(
            f"{field_label_html('History Entries')} "
            f"{len(history)}"
        )

        if not is_empty(updated):
            lines.append(
                f"{field_label_html('Updated')} "
                f"{html.escape(format_scalar('updated', updated))}"
            )

    else:
        lines.append(
            section_header_html(
                "Target"
            )
        )

        core_fields = (
            (
                "Target ID",
                target_id,
            ),
            (
                "Display Label",
                display_label,
            ),
            (
                "State",
                state,
            ),
            (
                "Geolocation",
                geolocation_status,
            ),
            (
                "Source SOI",
                source_soi_id,
            ),
            (
                "Location",
                location_text,
            ),
            (
                "Frequency",
                (
                    format_scalar(
                        "frequency_mhz",
                        frequency,
                    )
                    if not is_empty(
                        frequency
                    )
                    else None
                ),
            ),
            (
                "Node ID",
                node_id,
            ),
            (
                "Created",
                (
                    format_scalar(
                        "created_time",
                        target.get(
                            "created_time"
                        ),
                    )
                    if not is_empty(
                        target.get(
                            "created_time"
                        )
                    )
                    else None
                ),
            ),
            (
                "Updated",
                (
                    format_scalar(
                        "updated",
                        updated,
                    )
                    if not is_empty(
                        updated
                    )
                    else None
                ),
            ),
        )

        for label, value in (
            core_fields
        ):
            if is_empty(value):
                continue

            lines.append(
                "&nbsp;&nbsp;&nbsp;&nbsp;"
                f"{field_label_html(label)} "
                f"{html.escape(str(value))}"
            )

        append_section(
            lines,
            "Classification",
            classification,
        )

        append_section(
            lines,
            "Identity",
            identity,
        )

        append_section(
            lines,
            "Location Record",
            target.get("location"),
        )

        append_section(
            lines,
            "Wi-Fi",
            target.get("wifi"),
        )

        append_section(
            lines,
            "RF",
            target.get("rf"),
        )

        append_section(
            lines,
            "Geolocation",
            target.get("geolocate"),
        )

        if artifact_ids:
            append_section(
                lines,
                "Target Artifacts",
                artifact_ids,
                key_name="artifact_ids",
            )

        if artifact_links:
            append_section(
                lines,
                "Artifact Links",
                artifact_links,
                key_name="artifact_links",
            )

        if history:
            append_section(
                lines,
                "Operational History",
                history,
                key_name="history",
            )

        handled_keys = {
            "target_id",
            "uid",
            "id",
            "type",
            "display_label",
            "target_label",
            "name",
            "state",
            "target_state",
            "status",
            "geolocation_status",
            "geolocate_status",
            "source_soi_id",
            "target_frequency_mhz",
            "frequency_mhz",
            "frequency_hz",
            "frequency",
            "lat",
            "latitude",
            "lon",
            "longitude",
            "ce",
            "ce_m",
            "hae",
            "hae_m",
            "node_uid",
            "node_id",
            "created_time",
            "last_update_time",
            "updated",
            "updated_at",
            "time",
            "timestamp",
            "classification",
            "identity",
            "location",
            "wifi",
            "rf",
            "geolocate",
            "artifact_id",
            "artifact_ids",
            "artifact_links",
            "history",
        }

        remaining = {
            key: value
            for key, value in (
                target.items()
            )
            if (
                key not in handled_keys
                and key not in hidden_keys
                and not is_empty(value)
            )
        }

        append_section(
            lines,
            "Additional Fields",
            remaining,
        )

    dashboard.ui.label2_tactical_targets_details.setText(
        "<br>".join(lines)
    )

    dashboard.ui.label2_tactical_targets_details.setAlignment(
        QtCore.Qt.AlignLeft
        | QtCore.Qt.AlignTop
    )

    _updateTacticalTargetsDownloadDataButton(
        dashboard,
        target,
    )


def initialize_tactical_ecosystem_node_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Adds map and row-management actions to the Ecosystem Node Roster.

    Select All, Unselect, and Refresh Status remain visible because they are
    primary controls for the multi-node workflow.
    """
    table = dashboard.ui.tableWidget_tactical_ecosystem

    table.setContextMenuPolicy(
        QtCore.Qt.CustomContextMenu
    )

    table.customContextMenuRequested.connect(
        lambda position: _showTacticalEcosystemNodeContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalEcosystemNodeContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    table = dashboard.ui.tableWidget_tactical_ecosystem
    clicked_item = table.itemAt(position)

    if clicked_item is not None:
        row = clicked_item.row()

        # Preserve Ctrl/Shift multi-selection behavior. A normal right-click
        # on an unselected row makes that row the active selection.
        if not table.item(row, 0).isSelected():
            table.clearSelection()
            table.selectRow(row)

        table.setCurrentCell(
            row,
            clicked_item.column(),
        )

        update_selected_tactical_nodes(dashboard)

    current_row = table.currentRow()
    has_selection = current_row >= 0
    has_rows = table.rowCount() > 0

    menu = QtWidgets.QMenu(table)

    action_pan = menu.addAction("Pan to Node")
    action_pan.setEnabled(has_selection)

    menu.addSeparator()

    action_delete_row = menu.addAction("Delete Row")
    action_clear_rows = menu.addAction("Clear Rows")

    action_delete_row.setEnabled(has_selection)
    action_clear_rows.setEnabled(has_rows)

    selected_action = menu.exec_(
        table.viewport().mapToGlobal(position)
    )

    if selected_action == action_pan:
        _slotTacticalEcosystemPanToNodeClicked(
            dashboard
        )

    elif selected_action == action_delete_row:
        _slotTacticalEcosystemDeleteNodeRowClicked(
            dashboard
        )

    elif selected_action == action_clear_rows:
        _slotTacticalEcosystemClearNodeRowsClicked(
            dashboard
        )


def initialize_tactical_ecosystem_alert_context_menu(
    dashboard: QtCore.QObject,
):
    """
    Moves all secondary Alert actions into the Alerts table context menu.
    """
    table = dashboard.ui.tableWidget_tactical_ecosystem_alerts

    table.setContextMenuPolicy(
        QtCore.Qt.CustomContextMenu
    )

    table.customContextMenuRequested.connect(
        lambda position: _showTacticalEcosystemAlertContextMenu(
            dashboard,
            position,
        )
    )


@QtCore.pyqtSlot(QtCore.QObject, QtCore.QPoint)
def _showTacticalEcosystemAlertContextMenu(
    dashboard: QtCore.QObject,
    position: QtCore.QPoint,
):
    table = dashboard.ui.tableWidget_tactical_ecosystem_alerts
    clicked_item = table.itemAt(position)

    if clicked_item is not None:
        table.selectRow(clicked_item.row())
        table.setCurrentCell(
            clicked_item.row(),
            clicked_item.column(),
        )

    alert = get_selected_tactical_ecosystem_alert(
        dashboard
    )

    has_rows = table.rowCount() > 0
    has_selection = alert is not None

    has_location = False

    if alert:
        lat = alert.get("lat")
        lon = alert.get("lon")

        if (
            lat not in [None, "", "None"]
            and lon not in [None, "", "None"]
        ):
            try:
                float(lat)
                float(lon)
                has_location = True
            except Exception:
                has_location = False

    menu = QtWidgets.QMenu(table)

    action_plot = menu.addAction("Plot")
    action_plot_zoom = menu.addAction("Plot + Zoom")
    action_remove = menu.addAction("Remove From Map")

    action_plot.setEnabled(has_location)
    action_plot_zoom.setEnabled(has_location)
    action_remove.setEnabled(
        has_selection
    )

    menu.addSeparator()

    action_delete_row = menu.addAction("Delete Row")
    action_clear_rows = menu.addAction("Clear Rows")

    action_delete_row.setEnabled(has_selection)
    action_clear_rows.setEnabled(has_rows)

    selected_action = menu.exec_(
        table.viewport().mapToGlobal(position)
    )

    if selected_action == action_plot:
        _slotTacticalEcosystemAlertsPlotClicked(
            dashboard
        )

    elif selected_action == action_plot_zoom:
        _slotTacticalEcosystemAlertsPlotZoomClicked(
            dashboard
        )

    elif selected_action == action_remove:
        _slotTacticalEcosystemAlertsRemoveClicked(
            dashboard
        )

    elif selected_action == action_delete_row:
        _slotTacticalEcosystemAlertsDeleteRowClicked(
            dashboard
        )

    elif selected_action == action_clear_rows:
        _slotTacticalEcosystemAlertsClearRowsClicked(
            dashboard
        )


def _apply_tactical_details_panel_role(*widgets):
    """
    Applies the shared detailsPanel stylesheet role to widgets created
    programmatically and forces Qt to re-evaluate the active stylesheet.
    """
    for widget in widgets:
        if widget is None:
            continue

        widget.setProperty("uiRole", "detailsPanel")

        style = widget.style()
        if style is not None:
            style.unpolish(widget)
            style.polish(widget)

        widget.update()


def _updateTacticalTargetsDownloadDataButton(
    dashboard: QtCore.QObject,
    target: dict = None,
):
    """
    Update the global Targets Download Data button.

    The button always rebuilds the latest Target export. It never changes to
    Open Folder.
    """
    button = (
        dashboard.ui
        .pushButton_tactical_targets_download_data
    )

    if target is None:
        target_id = getattr(
            dashboard,
            "selected_tactical_target_id",
            None,
        )

        target = (
            dashboard.tactical_targets.get(
                target_id
            )
            if target_id
            else None
        )

    has_target = bool(
        isinstance(
            target,
            dict,
        )
        and target
    )

    button.setText(
        "Download Data"
    )

    button.setEnabled(
        has_target
    )

    if has_target:
        button.setToolTip(
            (
                "Download missing Target-owned artifacts, "
                "replace the existing Target data folder, "
                "and open the rebuilt folder."
            )
        )
    else:
        button.setToolTip(
            "Select a Target to download its data."
        )


@QtCore.pyqtSlot(QtCore.QObject)
def _slotTacticalTargetsDownloadDataClicked(
    dashboard: QtCore.QObject,
):
    """
    Rebuild and open data for the selected global Target.

    The previous disposable Target folder is always replaced. Verified cached
    artifacts are reused and only missing artifacts are downloaded.
    """
    target_id = getattr(
        dashboard,
        "selected_tactical_target_id",
        None,
    )

    target = (
        dashboard.tactical_targets.get(
            target_id
        )
        if target_id
        else None
    )

    if not isinstance(
        target,
        dict,
    ) or not target:
        dashboard.statusBar().showMessage(
            "Select a Target first.",
            5000,
        )
        return

    button = (
        dashboard.ui
        .pushButton_tactical_targets_download_data
    )

    button.setEnabled(
        False
    )
    button.setText(
        "Downloading..."
    )

    task = asyncio.create_task(
        _downloadTacticalTargetData(
            dashboard,
            target,
        )
    )

    def download_finished(
        completed_task,
    ):
        try:
            completed_task.result()

        except asyncio.CancelledError:
            pass

        except Exception as exc:
            dashboard.logger.error(
                "[Tactical] Target data task failed: "
                f"{exc}"
            )

        finally:
            _updateTacticalTargetsDownloadDataButton(
                dashboard,
                target,
            )

    task.add_done_callback(
        download_finished
    )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeVideoClicked(dashboard):
    """Starts video streaming on the selected Tactical node and opens the receiver."""
    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()

    if not uid:
        dashboard.logger.warning(
            "[Tactical] No node selected for video stream."
        )
        return

    node_state = (
        getattr(
            dashboard,
            "node_states",
            {},
        ).get(
            uid,
            {},
        )
        or {}
    )

    source_ip = str(
        node_state.get("node_ip_address")
        or node_state.get("ip")
        or ""
    ).strip()

    if source_ip.lower() == "ipc":
        source_ip = "127.0.0.1"

    if not source_ip:
        dashboard.logger.warning(
            "[Tactical] Selected node has no IP address for video streaming."
        )
        return

    parameters = {
        "rtsp_port": 8554,
        "device": "/dev/video0",
        "source_format": "YUY2",
        "width": 640,
        "height": 480,
        "fps": 30,
        "bitrate_kbps": 750,
    }

    await dashboard.backend.tacticalNodeExecute(
        [uid],
        "Base",
        "stream_video",
        parameters,
    )

    await asyncio.sleep(1.0)

    from fissure.Dashboard.Slots import MenuBarSlots

    MenuBarSlots._slotMenuVideoStreamReceiverClicked(
        dashboard,
        source_ip=source_ip,
    )


@qasync.asyncSlot(QtCore.QObject)
async def _slotTacticalNodeAudioClicked(dashboard):
    """Starts audio streaming on the selected Tactical node and opens the receiver."""
    uid = dashboard.ui.label2_tactical_node_uuid.text().strip()

    if not uid:
        dashboard.logger.warning(
            "[Tactical] No node selected for audio stream."
        )
        return

    from fissure.Dashboard.Slots import MenuBarSlots

    MenuBarSlots._slotMenuAudioStreamReceiverClicked(
        dashboard
    )

    await asyncio.sleep(0.25)

    parameters = {
        "destination_port": 5502,
        "sample_rate": 48000,
        "channels": 2,
        "bitrate_kbps": 32,
    }

    await dashboard.backend.tacticalNodeExecute(
        [uid],
        "Base",
        "stream_audio",
        parameters,
    )