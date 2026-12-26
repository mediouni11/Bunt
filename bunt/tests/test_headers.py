import unittest

from bunt.checks import headers

class HeaderTests(unittest.TestCase):
    def test_nothing(self):
        self.assertEqual(headers.analyze([])[0], 0)

    def test_hsts_over_http(self):
        pairs = [("Strict-Transport-Security", "max-age=31536000")]
        self.assertEqual(headers.hsts(pairs, False)["status"], "MISSING")

    def test_last_referrer_wins(self):
        pairs = [("Referrer-Policy", "no-referrer, unsafe-url")]
        self.assertEqual(headers.referrer(pairs)["status"], "WEAK")

    def test_frame_ancestors(self):
        pairs = [("content-security-policy", "frame-ancestors 'none'")]
        self.assertEqual(headers.framing(pairs)["status"], "OK")
