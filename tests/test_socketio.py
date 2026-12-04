"""Pure unit tests. No HTTP request or Docker required."""
import unittest
from scripts.check_socketio import parse_session


class SessionTests(unittest.TestCase):
    def test_valid_open_packet(self):
        self.assertEqual(parse_session('0{"sid":"example123","upgrades":["websocket"]}'), 'example123')

    def test_missing_open_prefix(self):
        with self.assertRaises(ValueError):
            parse_session('40')

    def test_invalid_json(self):
        with self.assertRaises(ValueError):
            parse_session('0broken')

    def test_missing_sid(self):
        with self.assertRaises(ValueError):
            parse_session('0{"upgrades":[]}')


if __name__ == '__main__':
    unittest.main()
