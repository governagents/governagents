"""The package's earlier name, `swayantra`, is the same package."""
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import governagents  # noqa: E402
import governagents.cli  # noqa: E402
import swayantra  # noqa: E402
from swayantra.client import PolicyDeniedError  # noqa: E402
from swayantra.langchain import as_langchain_tool  # noqa: E402,F401
from swayantra.signing import AgentKey  # noqa: E402


class EarlierName(unittest.TestCase):
    def test_same_objects(self):
        self.assertIs(PolicyDeniedError, governagents.PolicyDeniedError)
        self.assertIs(AgentKey, governagents.AgentKey)
        self.assertEqual(swayantra.__version__, governagents.__version__)
        self.assertEqual(swayantra.__all__, governagents.__all__)

    def test_module_command(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for name in ("swayantra", "governagents"):
            done = subprocess.run([sys.executable, "-W", "error", "-m", name, "egress", "--help"], cwd=root, capture_output=True, text=True, timeout=60)
            self.assertEqual((done.returncode, done.stderr), (0, ""))
            self.assertIn("python3 -m governagents", done.stdout)

    def test_environment_prefixes(self):
        pem = AgentKey.generate().to_pem()
        old = {"SWAYANTRA_URL": "https://old.example.invalid", "SWAYANTRA_TENANT": "acme", "SWAYANTRA_AGENT_ID": "a1", "SWAYANTRA_AGENT_KEY": pem}
        self.assertEqual(governagents.cli.client_from_env(old).base_url, "https://old.example.invalid")
        both = dict(old, GOVERNAGENTS_URL="https://new.example.invalid")
        self.assertEqual(governagents.cli.client_from_env(both).base_url, "https://new.example.invalid")


if __name__ == "__main__":
    unittest.main()
