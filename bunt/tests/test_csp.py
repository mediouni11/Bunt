import unittest
from bunt.checks import csp

GOOD = "default-src 'self'; object-src 'none'; base-uri 'none'"

class CspTests(unittest.TestCase):
    def test_strict(self):
        self.assertEqual(csp.problems(GOOD), [])

    def test_unsafe_inline(self):
        self.assertTrue(csp.problems(GOOD + "; script-src 'unsafe-inline'"))

    def test_nonce_overrides_unsafe_inline(self):
        self.assertEqual(csp.problems(GOOD + "; script-src 'nonce-abc' 'unsafe-inline'"), [])

    def test_style_inline_is_not_a_script_problem(self):
        self.assertEqual(csp.problems(GOOD + "; style-src 'unsafe-inline'"), [])
