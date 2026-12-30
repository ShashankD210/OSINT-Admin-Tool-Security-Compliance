import os
import tempfile
import unittest
from unittest import mock

from osint_admin_tool import (RateLimiter, diff_subdomains, filter_in_scope_subdomains, prune_history, validate_cron_schedule, validate_domain)


class DomainValidationTests(unittest.TestCase):
    def test_normalizes_domain(self):
        self.assertEqual(validate_domain(' Example.COM. '), 'example.com')

    def test_rejects_unsafe_inputs(self):
        values = ('https://example.com', '127.0.0.1', 'example.com:443', 'example.com/path', '-bad.example.com', 'bad..example.com')
        for value in values:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_domain(value)

    def test_empty_domain_is_allowed_for_email_only_scans(self):
        self.assertEqual(validate_domain(''), '')


class HistoryDiffTests(unittest.TestCase):
    def test_reports_added_and_removed_subdomains(self):
        previous = {'subdomains': ['old.example.com', 'keep.example.com']}
        current = ['keep.example.com', 'new.example.com']
        self.assertEqual(diff_subdomains(previous, current), {'new': ['new.example.com'], 'removed': ['old.example.com']})

class RateLimitTests(unittest.TestCase):
    def test_allows_limit_then_blocks_until_window_expires(self):
        limiter = RateLimiter(limit=2, window=10)
        self.assertTrue(limiter.allow("127.0.0.1", now=0))
        self.assertTrue(limiter.allow("127.0.0.1", now=1))
        self.assertFalse(limiter.allow("127.0.0.1", now=2))
        self.assertTrue(limiter.allow("127.0.0.1", now=11))


class RetentionTests(unittest.TestCase):
    def test_prunes_only_expired_json_history(self):
        with tempfile.TemporaryDirectory() as directory:
            expired = os.path.join(directory, "old.json")
            recent = os.path.join(directory, "new.json")
            other = os.path.join(directory, "keep.txt")
            for path in (expired, recent, other):
                with open(path, "w") as handle:
                    handle.write("{}")
            os.utime(expired, (1, 1))
            with mock.patch("osint_admin_tool.HISTORY_DIR", directory):
                self.assertEqual(prune_history(retention_days=1, now=86402), 1)
            self.assertFalse(os.path.exists(expired))
            self.assertTrue(os.path.exists(recent))
            self.assertTrue(os.path.exists(other))

class CronHintValidationTests(unittest.TestCase):
    def test_accepts_standard_safe_cron_schedule(self):
        self.assertEqual(validate_cron_schedule('0 6 * * 1'), '0 6 * * 1')

    def test_rejects_shell_syntax_and_invalid_field_count(self):
        for schedule in ('0 6 * * 1; touch /tmp/pwned', '0 6 * *', '0 6 * * 1\\nwhoami'):
            with self.subTest(schedule=schedule), self.assertRaises(ValueError):
                validate_cron_schedule(schedule)

class CertificateScopeTests(unittest.TestCase):
    def test_only_keeps_exact_domain_and_subdomains(self):
        names = ['example.com', 'www.example.com.', 'api.dev.example.com', 'example.com.attacker.test', 'attacker.test', '*.example.com', 'bad..example.com']
        self.assertEqual(filter_in_scope_subdomains('example.com', names), ['api.dev.example.com', 'example.com', 'www.example.com'])


if __name__ == '__main__':
    unittest.main()
