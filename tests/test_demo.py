"""The public demo page and the home page message."""
import json
import re
import unittest

from tests import support

from app import demo


class DemoResults(unittest.TestCase):

    def test_stored_results_match_what_preclear_really_says(self):
        # If this fails, PreClear's checks changed: run  python -m scripts.build_demo
        fresh = json.loads(json.dumps(demo.build()))
        self.assertEqual(demo.load(), fresh)

    def test_the_examples_tell_the_story_we_want(self):
        results = {e["key"]: e["result"] for e in demo.load()}
        self.assertEqual(results["vendor-bank-change"]["decision"], "DO_NOT_OPEN")
        self.assertIn("sender_vendor_lookalike", [s["key"] for s in results["vendor-bank-change"]["signs"]])
        self.assertEqual(results["invoice-attachment"]["decision"], "DO_NOT_OPEN")
        self.assertEqual(results["boss-gift-cards"]["decision"], "DO_NOT_OPEN")
        self.assertEqual(results["toll-text"]["decision"], "DO_NOT_OPEN")
        self.assertEqual(results["ordinary-message"]["decision"], "LOOKS_SAFE")

    def test_every_address_is_a_reserved_example_address(self):
        text = json.dumps(demo.load())
        domains = set(re.findall(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:com|net|org|io|co|us|biz|info|example)\b", text))
        self.assertTrue(domains)
        self.assertEqual({d for d in domains if not d.lower().endswith(".example")}, set())


class DemoPage(unittest.TestCase):

    def setUp(self):
        self.page = support.signed_out_client().get("/demo")

    def test_it_is_public_and_shows_every_example(self):
        self.assertEqual(self.page.status_code, 200)
        flat = " ".join(self.page.text.split())
        for example in demo.load():
            with self.subTest(example=example["key"]):
                self.assertIn(f'id="{example["key"]}"', self.page.text)
                self.assertIn(example["result"]["label"], flat)
        self.assertIn('href="/trial"', self.page.text)

    def test_example_addresses_are_never_clickable(self):
        self.assertIsNone(re.search(r'href="[^"]*\.example', self.page.text))

    def test_listed_and_linked(self):
        client = support.signed_out_client()
        self.assertIn("/demo<", client.get("/sitemap.xml").text)
        home = client.get("/").text
        self.assertIn('href="/demo"', home)
        self.assertIn("A second opinion before your team pays, opens or clicks.", " ".join(home.split()))


if __name__ == "__main__":
    unittest.main()
