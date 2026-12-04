import importlib.util
from pathlib import Path
import unittest

source = Path(__file__).resolve().parents[1] / 'monitoring/collector/normalize.py'
spec = importlib.util.spec_from_file_location('normalize', source)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class NormalizeTests(unittest.TestCase):
    def test_blocked_event(self):
        raw = {'transaction': {
            'unique_id': 'lab-42', 'time_stamp': 'Sat Nov 7 09:50:42 2026',
            'client_ip': '172.20.0.5', 'is_interrupted': True,
            'request': {'hostname': 'securejuicyshop.test', 'method': 'GET',
                        'uri': '/?lab_probe=test42',
                        'headers': {'X-Request-ID': 'nginx-42', 'X-Forwarded-For': '172.20.0.1'}},
            'response': {'http_code': 403},
            'messages': [
                {'message': 'OS File Access Attempt', 'details': {'ruleId': '930120'}},
                {'message': 'Inbound Anomaly Score Exceeded', 'details': {'ruleId': 949110}},
            ]}}
        event = mod.normalize(raw)
        self.assertEqual(event['http_status'], 403)
        self.assertEqual(event['rule_ids'], '930120,949110')
        self.assertEqual(event['request_id'], 'nginx-42')
        self.assertEqual(event['waf_decision'], 'blocked')
        self.assertTrue(event['is_interrupted'])
        self.assertEqual(event['host'], 'securejuicyshop.test')

    def test_no_messages(self):
        event = mod.normalize({'transaction': {'request': {}, 'response': {'http_code': '200'}}})
        self.assertEqual(event['event_type'], 'audit_transaction')
        self.assertEqual(event['waf_decision'], 'observed')
        self.assertEqual(event['rule_count'], 0)

    def test_invalid(self):
        self.assertIsNone(mod.normalize(None))

if __name__ == '__main__':
    unittest.main()
