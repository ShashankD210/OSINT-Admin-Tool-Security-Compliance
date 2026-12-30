import unittest

from osint_admin_tool import diff_subdomains, validate_domain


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


if __name__ == '__main__':
    unittest.main()
