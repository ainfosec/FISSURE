from PyQt5 import QtCore, QtWidgets, QtGui
import os
import fissure.utils


def _read_system_log(dashboard):
    """Read the active system log, reporting unavailable files to the user."""
    log_path = fissure.utils.get_log_file_path(dashboard.logger.name)
    if not log_path:
        QtWidgets.QMessageBox.warning(dashboard, "System Log", "No file logging handler is configured.")
        return None

    try:
        with open(log_path, encoding="utf-8", errors="replace") as log_file:
            return log_file.readlines()
    except OSError as error:
        QtWidgets.QMessageBox.warning(dashboard, "System Log", f"Could not read the log file:\n{log_path}\n\n{error}")
        return None


@QtCore.pyqtSlot(QtCore.QObject)
def _slotLogRefreshClicked(dashboard: QtCore.QObject):
    """Refresh the Log tab while excluding checked categories."""
    bad_words = []
    if dashboard.ui.checkBox_log_heartbeats.isChecked():
        bad_words.append('Heartbeat')
        bad_words.append('heartbeat')
    if dashboard.ui.checkBox_log_sensor_node.isChecked():
        bad_words.append('fissure.sensor node')
    if dashboard.ui.checkBox_log_dashboard.isChecked():
        bad_words.append('fissure.dashboard')
    if dashboard.ui.checkBox_log_hiprfisr.isChecked():
        bad_words.append('fissure.hiprfisr')
    if dashboard.ui.checkBox_log_debug.isChecked():
        bad_words.append('[DEBUG]')
    if dashboard.ui.checkBox_log_info.isChecked():
        bad_words.append('[INFO]')
    if dashboard.ui.checkBox_log_warning.isChecked():
        bad_words.append('[WARNING]')
    if dashboard.ui.checkBox_log_error.isChecked():
        bad_words.append('[ERROR]')

    log_lines = _read_system_log(dashboard)
    if log_lines is None:
        dashboard.ui.textEdit2_log.clear()
        return

    filtered_log_lines = [line for line in log_lines if not any(bad_word in line for bad_word in bad_words)]

    dashboard.ui.textEdit2_log.setPlainText(''.join(filtered_log_lines))
    dashboard.ui.textEdit2_log.moveCursor(QtGui.QTextCursor.End)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotLogRefreshPermitClicked(dashboard: QtCore.QObject):
    """Refresh the Log tab while including checked categories."""
    good_words = []
    if dashboard.ui.checkBox_log_heartbeats_permit.isChecked():
        good_words.append('Heartbeat')
        good_words.append('heartbeat')
    if dashboard.ui.checkBox_log_sensor_node_permit.isChecked():
        good_words.append('fissure.sensor node')
    if dashboard.ui.checkBox_log_dashboard_permit.isChecked():
        good_words.append('fissure.dashboard')
    if dashboard.ui.checkBox_log_hiprfisr_permit.isChecked():
        good_words.append('fissure.hiprfisr')
    if dashboard.ui.checkBox_log_debug_permit.isChecked():
        good_words.append('[DEBUG]')
    if dashboard.ui.checkBox_log_info_permit.isChecked():
        good_words.append('[INFO]')
    if dashboard.ui.checkBox_log_warning_permit.isChecked():
        good_words.append('[WARNING]')
    if dashboard.ui.checkBox_log_error_permit.isChecked():
        good_words.append('[ERROR]')

    log_lines = _read_system_log(dashboard)
    if log_lines is None:
        dashboard.ui.textEdit2_log.clear()
        return

    filtered_log_lines = [line for line in log_lines if any(good_word in line for good_word in good_words)]

    dashboard.ui.textEdit2_log.setPlainText(''.join(filtered_log_lines))
    dashboard.ui.textEdit2_log.moveCursor(QtGui.QTextCursor.End)


@QtCore.pyqtSlot(QtCore.QObject)
def _slotLogSaveAllClicked(dashboard: QtCore.QObject):
    """Save selected session log content to a new log file."""
    directory = os.path.join(fissure.utils.LOG_DIR, "Session Logs")

    dialog = QtWidgets.QFileDialog()
    dialog.setDirectory(directory)
    dialog.setFilter(dialog.filter() | QtCore.QDir.Hidden)
    dialog.setDefaultSuffix("log")
    dialog.setAcceptMode(QtWidgets.QFileDialog.AcceptSave)
    dialog.setNameFilters(["Log Files (*.log)"])

    if dialog.exec_() == QtWidgets.QDialog.Accepted:
        fname = str(dialog.selectedFiles()[0])
    else:
        fname = ""

    if not fname:
        return

    if not fname.endswith(".log"):
        fname += ".log"

    # Do not overwrite the active log with an exported session log.
    log_path = fissure.utils.get_log_file_path(dashboard.logger.name)
    if log_path and os.path.realpath(fname) == os.path.realpath(log_path):
        QtWidgets.QMessageBox.warning(dashboard, "Save Session Log", "Choose a file other than the active system log.")
        return

    # Read the source before opening the destination, so a missing system
    # log does not create or truncate an export file.
    log_lines = None
    if dashboard.ui.checkBox_log_system_log.isChecked():
        log_lines = _read_system_log(dashboard)
        if log_lines is None:
            return

    try:
        with open(fname, "w", encoding="utf-8") as new_file:
            if log_lines is not None:
                new_file.write("#########################################################################\n")
                new_file.write("############################## System Log ###############################\n")
                new_file.write("#########################################################################\n")
                new_file.writelines(log_lines)

            if dashboard.ui.checkBox_log_session_notes.isChecked():
                new_file.write("#########################################################################\n")
                new_file.write("############################# Session Notes #############################\n")
                new_file.write("#########################################################################\n")
                new_file.write(dashboard.ui.textEdit1_log_notes.toPlainText())
    except OSError as error:
        QtWidgets.QMessageBox.warning(dashboard, "Save Session Log", f"Could not save the session log:\n{fname}\n\n{error}")


@QtCore.pyqtSlot(QtCore.QObject)
def _slotLogOptionsClicked(dashboard: QtCore.QObject):
    """
    Opens the Options dialog to make it easier to set the log level.
    """
    # Open the Menu
    fissure.Dashboard.Slots.MenuBarSlots._slotMenuOptionsClicked(dashboard)