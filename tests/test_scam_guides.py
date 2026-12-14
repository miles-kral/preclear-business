"""Public scam guides: content rules, stored results, pages and search setup."""
import json
import re
import unittest
from unittest import mock

from markupsafe import escape

from tests import support

from app import scam_guides
from app.scam_guides import CATEGORIES, GUIDE_BY_SLUG, GUIDES

PHONE = re.compile(r"\(?\d{3}\)?[\s.-]?\d{3}[\s.-]\d{4}")
DOMAIN = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:com|net|org|io|co|us|biz|info|gov|example)\b")


class GuideContent(unittest.TestCase):

    def test_every_guide_is_complete(self):
        categories = {key for key, _ in CATEGORIES}
        for guide in GUIDES:
            with self.subTest(guide=guide.slug):
                self.assertRegex(guide.slug, r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
                self.assertTrue(guide.title.endswith("?"))
                self.assertLessEqual(len(guide.description), 160)
                self.assertGreater(len(guide.description), 50)
                self.assertIn(guide.category, categories)
                self.assertIn(guide.kind, ("Email", "Text message"))
                self.assertGreaterEqual(len(guide.how), 2)
                self.assertGreaterEqual(len(guide.signs), 3)
                self.assertGreaterEqual(len(guide.steps), 3)
                self.assertTrue(guide.report)
                self.assertGreaterEqual(len(guide.sources), 2)
                for _, address in guide.sources:
                    self.assertTrue(address.startswith("https://"))
                self.assertEqual(len(guide.related), 3)
                self.assertNotIn(guide.slug, guide.related)
                for slug in guide.related:
                    self.assertIn(slug, GUIDE_BY_SLUG)

    def test_slugs_are_unique(self):
        self.assertEqual(len(GUIDE_BY_SLUG), len(GUIDES))

    def test_examples_use_made_up_numbers_and_addresses(self):
        for guide in GUIDES:
            text = " ".join(guide.shown.values())
            with self.subTest(guide=guide.slug):
                for number in PHONE.findall(text):
                    digits = re.sub(r"\D", "", number)[-7:]
                    self.assertRegex(digits, r"^55501\d\d$", f"{number} isn't a 555-01xx number")
                for domain in DOMAIN.findall(text):
                    self.assertTrue(domain.lower().endswith(".example"), domain)


class GuideResults(unittest.TestCase):

    def test_stored_results_match_what_preclear_really_says(self):
        # If this fails, PreClear's checks changed: run  python -m scripts.build_scam_guides
        fresh = json.loads(json.dumps(scam_guides.build()))
        self.assertEqual(scam_guides.load(), fresh)

    def test_no_example_ever_looks_safe(self):
        for slug, result in scam_guides.load().items():
            with self.subTest(guide=slug):
                self.assertNotEqual(result["decision"], "LOOKS_SAFE")
                # Flagged for the scam itself, not only the reserved ending.
                self.assertTrue({s["key"] for s in result["signs"]} - {"unknown_ending"})

    def test_every_guide_has_a_result(self):
        self.assertEqual(set(scam_guides.load()), set(GUIDE_BY_SLUG))


class GuidePages(unittest.TestCase):

    def setUp(self):
        self.client = support.signed_out_client()

    def test_index_lists_every_guide(self):
        page = self.client.get("/scams")
        self.assertEqual(page.status_code, 200)
        for guide in GUIDES:
            self.assertIn(f'href="/scams/{guide.slug}"', page.text)
        self.assertIn('rel="canonical"', page.text)

    def test_each_guide_renders_with_its_answer_and_result(self):
        results = scam_guides.load()
        for guide in GUIDES:
            with self.subTest(guide=guide.slug):
                page = self.client.get(f"/scams/{guide.slug}")
                self.assertEqual(page.status_code, 200)
                flat = " ".join(page.text.split())
                self.assertIn(str(escape(f"{guide.title} | PreClear Business")), flat)
                canonical = re.search(r'rel="canonical"\s+href="([^"]+)"', page.text).group(1)
                self.assertTrue(canonical.endswith(f"/scams/{guide.slug}"))
                self.assertIn(results[guide.slug]["label"], flat)
                self.assertIn('href="/trial"', page.text)
                self.assertIsNone(re.search(r'href="[^"]*\.example', page.text))

    def test_structured_data_is_a_valid_faq(self):
        guide = GUIDES[0]
        page = self.client.get(f"/scams/{guide.slug}").text
        blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', page, re.S)
        data = [json.loads(block) for block in blocks]
        faq = next(d for d in data if d.get("@type") == "FAQPage")
        self.assertEqual(faq["mainEntity"][0]["name"], guide.title)
        self.assertEqual(faq["mainEntity"][0]["acceptedAnswer"]["text"], guide.short_answer)
        self.assertTrue(any(d.get("@type") == "BreadcrumbList" for d in data))

    def test_unknown_guide_is_not_found(self):
        self.assertEqual(self.client.get("/scams/not-a-real-scam").status_code, 404)

    def test_listed_for_search_engines_and_linked(self):
        sitemap = self.client.get("/sitemap.xml").text
        self.assertIn("/scams</loc>", sitemap)
        for guide in GUIDES:
            self.assertIn(f"/scams/{guide.slug}</loc>", sitemap)
        self.assertIn("Sitemap:", self.client.get("/robots.txt").text)
        home = self.client.get("/").text
        self.assertIn('href="/scams"', home)

    def test_canonical_never_includes_a_query_string(self):
        page = self.client.get("/pricing?utm_source=test").text
        canonical = re.search(r'rel="canonical"\s+href="([^"]+)"', page).group(1)
        self.assertNotIn("?", canonical)


class SignedInMembers(unittest.TestCase):

    def test_members_are_sent_to_their_own_check(self):
        client = support.signed_in_client()
        org = support.organization()
        info = support.account()
        org.forward_environment_id = info["environment_id"]
        info["db"].commit()
        try:
            with mock.patch("app.config.INBOUND_EMAIL_ADDRESS", "check@scan.yourcompany.example"):
                page = client.get(f"/scams/{GUIDES[0].slug}").text
            self.assertIn("check@scan.yourcompany.example", page)
            self.assertIn('href="/analyze"', page)
            self.assertNotIn("Request a Free Trial", page)
        finally:
            org = support.organization()
            org.forward_environment_id = None
            info["db"].commit()
            support.signed_out_client()


if __name__ == "__main__":
    unittest.main()
