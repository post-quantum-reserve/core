"""Keep public discovery metadata consistent with the pre-launch repository."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DiscoveryTests(unittest.TestCase):
    def test_contributor_metadata(self):
        manifest = json.loads((ROOT / "agent-manifest.json").read_text(encoding="utf-8"))
        card = json.loads((ROOT / ".well-known/agent-card.json").read_text(encoding="utf-8"))
        index = (ROOT / "llms.txt").read_text(encoding="utf-8")
        # Revisit with evidence of an actual implementation when a service ships.
        self.assertEqual(manifest["supported_protocols"], [])
        self.assertEqual(card["kind"], "contributor-metadata")
        self.assertEqual(card["url"], manifest["project"]["repository"])
        for field in ("capabilities", "authentication", "defaultInputModes", "defaultOutputModes"):
            self.assertNotIn(field, card)
        self.assertIn("(./.well-known/agent-card.json)", index)
        self.assertIn("(./agent-manifest.json)", index)
        self.assertNotRegex(index + card["description"], r"(?i)\b(?:A2A|MCP) (?:discovery |agent )?(?:card|server|endpoint)\b")
