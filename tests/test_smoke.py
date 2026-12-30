import unittest

import admind


class Package(unittest.TestCase):
    def test_version(self):
        self.assertEqual(admind.__version__, "0.2.0-dev")


if __name__ == "__main__":
    unittest.main()
