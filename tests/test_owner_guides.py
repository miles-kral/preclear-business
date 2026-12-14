"""Public guides for owners: prevention and what to do after a loss."""
import json
import re
import unittest

from markupsafe import escape

from tests import support

from app import owner_guides, scam_guides
from app.owner_guides import GUIDES


class OwnerGuideContent(unittest.TestCase):

    def test_every_guide_is_complete(self):
        for guide in GUIDES:
            with self.subTest(guide=guide.slug):
                self.assertRegex(guide.slug, r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
                self.assertLessEqual(len(guide.description), 160)
                self.assertGreater(len(guide.description), 50)
                self.assertGreaterEqual(len(guide.sections), 2)
                for section in guide.sections:
                    self.assertTrue(section.paragraphs or section.items)
                self.assertGreaterEqual(len(guide.sources), 2)
                for _, address in guide.sources:
                    self.assertTrue(address.startswith("https://"))
                for slug in guide.related_scams:
                    self.assertIn(slug, scam_guides.GUIDE_BY_SLUG)

    def test_slugs_dont_clash_with_scam_guides(self):
        self.assertFalse(set(owner_guides.GUIDE_BY_SLUG) & set(scam_guides.GUIDE_BY_SLUG))

    def test_policy_template_has_the_essentials(self):
        template = owner_guides.POLICY_TEMPLATE
        for phrase in ("phone number from our own records", "second person", "direct deposit",
                       "gift cards", "recall", "ic3.gov"):
            self.assertIn(phrase, template)
        self.assertIn("[Company Name]", template)


class OwnerGuidePages(unittest.TestCase):

    def setUp(self):
        self.client = support.signed_out_client()

    def test_each_guide_renders(self):
        for guide in GUIDES:
            with self.subTest(guide=guide.slug):
                page = self.client.get(f"/guides/{guide.slug}")
                self.assertEqual(page.status_code, 200)
                flat = " ".join(page.text.split())
                self.assertIn(str(escape(guide.title)), flat)
                self.assertIn(str(escape(guide.short_answer)), flat)
                canonical = re.search(r'rel="canonical"\s+href="([^"]+)"', page.text).group(1)
                self.assertTrue(canonical.endswith(f"/guides/{guide.slug}"))
                blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', page.text, re.S)
                types = {json.loads(block).get("@type") for block in blocks}
                self.assertIn("Article", types)
                self.assertIn("BreadcrumbList", types)

    def test_policy_can_be_copied_and_downloaded(self):
        page = self.client.get("/guides/payment-verification-policy").text
        self.assertIn('data-copy-from="policy-template"', page)
        self.assertIn('src="/static/js/guides.js"', page)
        download = self.client.get("/guides/payment-verification-policy.txt")
        self.assertEqual(download.status_code, 200)
        self.assertIn("attachment", download.headers["content-disposition"])
        self.assertEqual(download.text, owner_guides.POLICY_TEMPLATE)

    def test_unknown_guide_is_not_found(self):
        self.assertEqual(self.client.get("/guides/not-a-guide").status_code, 404)

    def test_listed_and_linked(self):
        sitemap = self.client.get("/sitemap.xml").text
        index = self.client.get("/scams").text
        for guide in GUIDES:
            self.assertIn(f"/guides/{guide.slug}</loc>", sitemap)
            self.assertIn(f'href="/guides/{guide.slug}"', index)
        payment_guide = self.client.get("/scams/vendor-bank-details-change").text
        self.assertIn('href="/guides/paid-a-scammer"', payment_guide)
        self.assertIn('href="/guides/payment-verification-policy"', payment_guide)


if __name__ == "__main__":
    unittest.main()
