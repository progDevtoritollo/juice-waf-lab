"""Check OpenObserve query construction without network access."""
import json
import unittest
from unittest.mock import patch
from scripts.check_monitoring import search, main


class SearchTests(unittest.TestCase):
    @patch('scripts.check_monitoring.urllib.request.urlopen')
    def test_query_contains_unique_test_id(self, open_url):
        class MockResponse:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self):
                return b'{"hits": []}'
        open_url.return_value = MockResponse()
        cfg = {'LAB_O2_PORT': '5080',
               'ZO_ROOT_USER_EMAIL': 'lab@example.test',
               'ZO_ROOT_USER_PASSWORD': 'example-secret'}
        hits = search('waf_events', 'labcheck-123-456', cfg)
        self.assertEqual(hits, [])
        request = open_url.call_args.args[0]
        body = json.loads(request.data)
        self.assertIn('labcheck-123-456', body['query']['sql'])
        self.assertEqual(request.get_method(), 'POST')

    def test_missing_or_invalid_test_id(self):
        self.assertEqual(main(''), 2)
        self.assertEqual(main("labcheck-1-2' OR 1=1"), 2)


if __name__ == '__main__':
    unittest.main()
