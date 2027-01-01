# This source file is test_snowflake_manifest.py.
#
# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

import importlib
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch


class SnowflakeManifestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(Path("snowflake.json").read_text())

    def test_app_does_not_shadow_the_driver_namespace(self):
        with TemporaryDirectory() as directory:
            stage = Path(directory)
            app_root = stage / "bundle"
            app_root.mkdir()
            (app_root / "snowflake").symlink_to(
                Path(__file__).resolve().parent, target_is_directory=True
            )
            site_packages = stage / "site-packages"
            driver_namespace = site_packages / "snowflake"
            driver_namespace.mkdir(parents=True)
            driver_module = driver_namespace / "connector.py"
            driver_module.touch()

            with (
                patch.dict(sys.modules),
                patch.object(sys, "path", [str(app_root), str(site_packages), *sys.path]),
            ):
                sys.modules.pop("snowflake", None)
                sys.modules.pop("snowflake.connector", None)
                driver = importlib.import_module("snowflake.connector")

            assert Path(driver.__file__) == driver_module  # noqa: S101

    def test_disable_user_documents_session_scope(self):
        action = next(
            action for action in self.manifest["actions"] if action["identifier"] == "disable_user"
        )

        assert "Existing sessions are not terminated" in action["description"]  # noqa: S101
        output_paths = {output["data_path"] for output in action["output"]}
        assert "action_result.summary.new_login_status" in output_paths  # noqa: S101
        assert "action_result.summary.existing_sessions" in output_paths  # noqa: S101

    def test_update_network_policy_documents_omitted_fields(self):
        action = next(
            action
            for action in self.manifest["actions"]
            if action["identifier"] == "update_network_policy"
        )

        for parameter_name in ("allowed_ip_list", "blocked_ip_list", "comment"):
            with self.subTest(parameter_name=parameter_name):
                assert (  # noqa: S101
                    "Omit to leave unchanged" in action["parameters"][parameter_name]["description"]
                )


if __name__ == "__main__":
    unittest.main()
