#!/usr/bin/env python3
"""Host mocks run the real pinned agent init. Set XXMESH_AGENT_SOURCE checkout."""
import importlib.util
import os
from pathlib import Path
import subprocess
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("prep", HERE / "prepare-g7716v6-xxmesh.py")
prep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prep)


class AgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(os.environ["XXMESH_AGENT_SOURCE"])
        if prep.git(cls.root, "rev-parse", "HEAD") != prep.AGENT_SHA:
            raise ValueError("wrong agent commit")
        path = cls.root / "zmesh-agent/files/zmesh-agent.init"
        prep.verify_agent_init(path)
        cls.init = path.read_text(encoding="utf-8")

    def run_agent(self, **settings):
        values = {
            "zmesh.global.enabled": "1", "zmesh.global.role": "agent",
            "zmesh.global.auto_adopt_fttr": "0",
        }
        values.update(settings.pop("uci", {}))
        env = dict(os.environ)
        env.update(PRPL_PRESENT="0", CONTROLLER_INSTALLED="1", LIVE="0")
        env.update(settings)
        env.update({"U_" + key.replace(".", "_"): value for key, value in values.items()})
        init = self.init.replace('[ -x /etc/init.d/prplmesh ]', '[ "$PRPL_PRESENT" = 1 ]')
        init = init.replace('[ -x /usr/sbin/zmeshd ]', '[ "$CONTROLLER_INSTALLED" = 1 ]')
        mocks = r'''
PROG=/bin/true
recover_pending_net_adopt() { :; }
uci() { local key="${@: -1}"; key="U_${key//./_}"; [ -n "${!key+x}" ] || return 1; printf '%s\n' "${!key}"; }
logger() { :; }
pidof() { [ "$LIVE" = 1 ]; }
procd_open_instance() { echo INSTANCE; }
procd_set_param() { printf '%s\n' "$*"; }
procd_append_param() { printf '%s\n' "$*"; }
procd_close_instance() { :; }
start_service
'''
        result = subprocess.run(["bash", "-c", init + mocks], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_stale_prpl_config(self):
        self.assertIn("INSTANCE", self.run_agent(uci={"prplmesh.config.enabled": "1"}))

    def test_installed_prpl_enabled(self):
        self.assertNotIn("INSTANCE", self.run_agent(PRPL_PRESENT="1", uci={"prplmesh.config.enabled": "1"}))

    def test_agent_role_runs(self):
        self.assertIn("INSTANCE", self.run_agent())

    def test_mesh_disabled_idle(self):
        self.assertNotIn("INSTANCE", self.run_agent(uci={"zmesh.global.enabled": "0"}))

    def test_configured_controller_idle(self):
        self.assertNotIn("INSTANCE", self.run_agent(uci={"zmesh.global.role": "controller", "zmesh.global.onboard_state": "configured"}))

    def test_live_controller_idle(self):
        self.assertNotIn("INSTANCE", self.run_agent(LIVE="1", uci={"zmesh.global.role": "controller"}))

    def test_standalone_controller_allows_agent(self):
        self.assertIn("INSTANCE", self.run_agent(uci={"zmesh.global.role": "controller"}))

    def test_adoption_disabled(self):
        self.assertNotIn("--fttr-adopt", self.run_agent())

    def test_adoption_explicit_on(self):
        self.assertIn("--fttr-adopt", self.run_agent(uci={"zmesh.global.auto_adopt_fttr": "1"}))

    def test_user_disabled(self):
        self.assertNotIn("INSTANCE", self.run_agent(uci={"zmesh.global.user_disabled": "1"}))


class DefaultsTests(unittest.TestCase):
    def test_overlay_idle(self):
        text = (HERE / "files/etc/uci-defaults/99-g7716v6-hyfy-defaults").read_text(encoding="utf-8")
        self.assertIn("zmesh.global.enabled='0'", text)
        self.assertIn("zmesh.global.auto_adopt_fttr='0'", text)
        self.assertNotIn("zmesh.global.passphrase=", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
