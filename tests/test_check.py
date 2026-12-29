import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import check

URL = "https://example.org/"


class Spam(unittest.TestCase):
    def test_hidden_gambling_links(self):
        body = '<div style="position:absolute; left:-9999px"><a href="https://slot88.example/">x</a></div>'
        level, text = check.spam_findings(URL, body, "example.org")[0]
        self.assertEqual(level, "High")
        self.assertIn("slot88[.]example", text)

    def test_hidden_plain_links_are_only_to_check(self):
        body = '<div style="display:none"><a href="https://partner.example/">Partner</a></div>'
        self.assertEqual(check.spam_findings(URL, body, "example.org")[0][0], "Check")

    def test_own_links_are_ignored(self):
        body = '<div style="display:none"><a href="/about">About</a><a href="https://www.example.org/x">x</a></div>'
        self.assertEqual(check.spam_findings(URL, body, "example.org"), [])


    def test_judiciary_is_not_gambling(self):
        body = '<a href="https://judiciary.example.in/">Courts</a><a href="https://x.example/">Payday loan</a>'
        self.assertNotIn("High", [f[0] for f in check.spam_findings(URL, body, "example.org")])


class Input(unittest.TestCase):
    def test_bad_names_do_not_crash(self):
        for text in ("[abc", "a..example.com", "x" * 80 + ".com", "nodot"):
            self.assertIsNone(check.domain_name(text), text)
        self.assertEqual(check.domain_name("https://Example.ORG/page"), "example.org")


class Page(unittest.TestCase):
    def test_policy_documents_are_not_lists(self):
        body = '<a href="/borrowers-fair-practice-code.pdf">Code</a><a href="/membership-checklist.pdf">Form</a>'
        self.assertNotIn("list of people", str(check.page_findings(URL, body, {}, [])))


    def test_member_list_and_version(self):
        body = '<meta name="generator" content="WordPress 5.1.2"><a href="/members.pdf">List of members</a>'
        texts = " ".join(t for _, t in check.page_findings(URL, body, {}, ["id=1; Path=/"]))
        self.assertIn("WordPress 5.1.2", texts)
        self.assertIn("members.pdf", texts)
        self.assertIn("Secure and HttpOnly", texts)


class Email(unittest.TestCase):
    def test_missing_records(self):
        self.assertEqual(len(check.email_findings("example.org", [], [], [])), 2)

    def test_failed_lookup_is_not_a_fault(self):
        self.assertEqual(check.email_findings("example.org", None, [], [])[0][0], "Check")


if __name__ == "__main__":
    unittest.main()
