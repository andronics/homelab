"""Load the two scripts for the tests. Everything the tests feed them is made up."""

import importlib.util
import os
import sys

FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FOLDER)

import wanmon  # noqa: E402

_spec = importlib.util.spec_from_file_location("wanmon_report",
                                               os.path.join(FOLDER, "wanmon-report.py"))
report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report)


class Memory:
    """A writer that keeps the records."""

    def __init__(self):
        self.records = []

    def prepare(self):
        pass

    def write(self, record):
        self.records.append(record)

    def close(self):
        pass

    def events(self, name):
        return [r for r in self.records if r.get("event") == name]
