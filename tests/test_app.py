import os
import unittest
from unittest.mock import patch

import requests
import streamlit as st
from streamlit.testing.v1 import AppTest

from src import secrets
from src.utils import PROJECT_ROOT


def click(app: AppTest, label: str) -> AppTest:
    return next(button for button in app.button if button.label == label).click().run()


class AppTests(unittest.TestCase):
    def setUp(self):
        blank = dict.fromkeys(
            ("OPENAI_API_KEY", "VT_API_KEY", "ABUSEIPDB_API_KEY", "LIVE_LOG_PATH", "LIVE_LOG_DIRS"), ""
        )
        # No network, and no keys from the developer's own configuration.
        for patcher in (
            patch.dict(os.environ, blank),
            patch.object(secrets, "ENV_FILE", PROJECT_ROOT / "missing.env"),
            patch.object(type(st.secrets), "get", side_effect=FileNotFoundError),
            patch("src.geoip.requests.get", side_effect=requests.ConnectionError("network disabled in tests")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=60).run()

    def test_demo_log_renders(self):
        click(self.app, "Run Demo Log")
        self.assertFalse(self.app.exception)
        self.assertIn("Alerts", [metric.label for metric in self.app.metric])

    def test_ai_report_without_key_shows_error(self):
        click(self.app, "Run Demo Log")
        click(self.app, "Generate AI Report")
        self.assertFalse(self.app.exception)
        self.assertTrue(any("OPENAI_API_KEY" in error.value for error in self.app.error))

    def test_live_monitor_refuses_other_files(self):
        self.app.sidebar.radio[0].set_value("Live Monitor").run()
        self.assertFalse(self.app.exception)
        path = next(field for field in self.app.text_input if field.label == "Log file path")
        path.set_value("/etc/passwd").run()
        self.assertTrue(any("Live Monitor can only read" in error.value for error in self.app.error))
        self.assertEqual(len(self.app.metric), 0)


if __name__ == "__main__":
    unittest.main()
