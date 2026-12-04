"""Offline checks of routing, mounted WAF exception and public release scope."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ConfigTests(unittest.TestCase):
    def test_three_vhosts(self):
        config = (ROOT / 'nginx/default.conf').read_text()
        for hostname in ('juicyshop.test', 'securejuicyshop.test', 'siem.test'):
            self.assertIn(f'server_name {hostname};', config)
        self.assertIn('proxy_pass http://openobserve:5080;', config)
        self.assertIn('access_log off;', config)
        self.assertIn('proxy_set_header Upgrade $http_upgrade;', config)

    def test_vector_credentials(self):
        compose = (ROOT / 'compose.yaml').read_text()
        vector = (ROOT / 'monitoring/vector/vector.yaml').read_text()
        for name in ('ZO_ROOT_USER_EMAIL', 'ZO_ROOT_USER_PASSWORD'):
            self.assertIn(name, compose)
            self.assertIn('${' + name + '}', vector)
        self.assertIn('VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION: "true"', compose)
        self.assertEqual(compose.count('VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION:'), 1)

    def test_socketio_exception_is_scoped(self):
        compose = (ROOT / 'compose.yaml').read_text()
        config = (ROOT / 'waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf').read_text()
        self.assertIn('REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro', compose)
        for text in ('REQUEST_HEADERS:Host "@streq securejuicyshop.test"',
                     'REQUEST_METHOD "@streq POST"',
                     'REQUEST_FILENAME "@streq /socket.io/"',
                     'ARGS_GET:EIO "@streq 4"',
                     'ARGS_GET:transport "@streq polling"',
                     'ctl:ruleRemoveById=920420'):
            self.assertIn(text, config)
        self.assertNotIn('ctl:ruleEngine=Off', config)
        self.assertNotIn('ctl:ruleRemoveById=949110', config)

    def test_start_script_runs_smoke_test(self):
        start = (ROOT / 'scripts/start.sh').read_text()
        self.assertIn('bash scripts/check.sh', start)
        self.assertIn('--no-check', start)
        self.assertNotIn('down -v', start)
        self.assertNotIn('purge-volumes', start)

    def test_no_private_or_reporting_files(self):
        for rel in ('reports', 'evidence', 'scripts/retire-old-lab.sh',
                    'docs/old-lab-cleanup.md'):
            self.assertFalse((ROOT / rel).exists(), f'Unexpected public file: {rel}')
        ignore = (ROOT / '.gitignore').read_text()
        self.assertIn('.env\n', ignore)
        self.assertIn('runtime/\n', ignore)


if __name__ == '__main__':
    unittest.main()
