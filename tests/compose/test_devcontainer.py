"""Check the resolved Compose contracts without starting containers."""

import json
from pathlib import Path
import subprocess
import unittest
import xml.etree.ElementTree as ET


def services(compose_file):
    output = subprocess.check_output([
        "docker", "compose", "--env-file", "/dev/null", "-f", compose_file,
        "--profile", "dev", "config", "--format", "json",
    ])
    return json.loads(output)["services"]


def mounts(service):
    return {entry["target"]: entry for entry in service["volumes"]}


class DevelopmentTest(unittest.TestCase):
    def test_native_and_compose_builds_are_isolated(self):
        standalone = services("docker-compose.yml")["smirkly-auth-dev"]
        native = services("docker-compose.devcontainer.yml")["smirkly-auth-workspace"]
        self.assertNotEqual(standalone["image"], native["image"])
        path = "/workspace/build-debug"
        self.assertNotEqual(mounts(standalone)[path]["source"], mounts(native)[path]["source"])

    def test_openbao_workspace(self):
        spec = Path(".devcontainer/openbao/devcontainer.json")
        config = json.loads(spec.read_text())
        stack = services(spec.parent / config["dockerComposeFile"])
        workspace = stack[config["service"]]
        self.assertNotIn("smirkly-auth", stack)
        self.assertNotIn("secrets", workspace["networks"])
        deps = workspace["depends_on"]
        self.assertEqual(deps["openbao-agent-auth"]["condition"], "service_healthy")
        self.assertEqual(deps["smirkly-migrate-devcontainer"]["condition"], "service_completed_successfully")
        volumes = mounts(workspace)
        rendered = volumes["/run/secrets/smirkly-auth"]
        self.assertTrue(rendered["read_only"])
        self.assertEqual(rendered["source"], "openbao-auth-secrets")
        self.assertNotIn("openbao-auth-approle", [v.get("source") for v in volumes.values()])
        self.assertEqual(volumes["/workspace/configs/secrets"]["type"], "tmpfs")
        config_path = volumes["/workspace/configs/config_vars.yaml"]["source"]
        self.assertEqual(Path(config_path).name, "config_vars.secdist.yaml")

    def test_clion_runs_the_debug_target_from_the_project_root(self):
        run = ET.parse(".run/Auth Dev Container.run.xml").find("configuration")
        self.assertEqual(run.get("TARGET_NAME"), "smirkly-auth")
        self.assertEqual(run.get("CONFIG_NAME"), "debug")
        self.assertEqual(run.get("WORKING_DIR"), "file://$PROJECT_DIR$")
        self.assertEqual(run.get("PROGRAM_PARAMS"), "--config $PROJECT_DIR$/configs/static_config.yaml")
