#!/usr/bin/env python3
"""Regression tests for the active FISSURE log file (issue #41)."""

import importlib.util
import logging
from pathlib import Path

import pytest

# Load common.py without importing unrelated FISSURE utilities.
_COMMON_PATH = Path(__file__).resolve().parents[2] / "fissure" / "utils" / "common.py"
_spec = importlib.util.spec_from_file_location("fissure_utils_common_under_test", _COMMON_PATH)
common = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(common)


@pytest.fixture
def isolated_logger():
    logger = logging.getLogger("fissure_log_path_test")
    saved_handlers, saved_propagate = logger.handlers, logger.propagate
    logger.handlers = []
    logger.propagate = False
    try:
        yield logger
    finally:
        for handler in logger.handlers:
            handler.close()
        logger.handlers = saved_handlers
        logger.propagate = saved_propagate


@pytest.mark.parametrize("filename", ["event.log", "renamed.log"])
def test_active_file_handler(isolated_logger, tmp_path, filename):
    path = tmp_path / filename
    isolated_logger.addHandler(logging.StreamHandler())
    isolated_logger.addHandler(logging.FileHandler(path))
    assert common.get_log_file_path(isolated_logger.name) == str(path)


def test_inherited_file_handler(isolated_logger, tmp_path):
    path = tmp_path / "event.log"
    isolated_logger.addHandler(logging.FileHandler(path))
    child = logging.getLogger(isolated_logger.name + ".sensor_node")
    assert common.get_log_file_path(child.name) == str(path)


def test_no_file_handler(isolated_logger):
    isolated_logger.addHandler(logging.StreamHandler())
    assert common.get_log_file_path(isolated_logger.name) is None