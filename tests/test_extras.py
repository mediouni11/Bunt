import unittest

from bunt.checks import cookies, cors, disclosure

class ExtraTests(unittest.TestCase):
    def test_cookie(self):
        self.assertTrue(cookies.check([("Set-Cookie", "id=1")], True))
        safe = "id=1; Secure; HttpOnly; SameSite=Lax"
        self.assertEqual(cookies.check([("Set-Cookie", safe)], True), [])

    def test_cors(self):
        self.assertTrue(cors.check([("Access-Control-Allow-Origin", cors.TEST_ORIGIN)]))

    def test_version(self):
        self.assertTrue(disclosure.check([("Server", "nginx/1.18.0")]))
        self.assertEqual(disclosure.check([("Server", "nginx")]), [])
