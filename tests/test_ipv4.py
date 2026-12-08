import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Python-Tools'))
from ipv4 import normalize

class TestIPv4(unittest.TestCase):
    def test_decimal(self):
        self.assertEqual(normalize('3221225985'), '192.0.2.1')
    def test_hex(self):
        self.assertEqual(normalize('0xC0000201'), '192.0.2.1')
    def test_octal(self):
        self.assertEqual(normalize('030000001001'), '192.0.2.1')
    def test_invalid(self):
        with self.assertRaises(ValueError):
            normalize('4294967296')
