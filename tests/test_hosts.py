import os
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from certbot_castle import hosts  # noqa: E402
from certbot_castle.hosts import END, START, HostsError, HostsFile, usable_names  # noqa: E402


class HostsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.hosts = HostsFile(os.path.join(self.dir, 'hosts'))

    def write(self, data):
        with open(self.hosts.path, 'wb') as f:
            f.write(data)

    def read(self, path=None):
        with open(path or self.hosts.path, 'rb') as f:
            return f.read()

    def test_usable_names(self):
        self.assertEqual(usable_names(['localhost', '::1', '10.0.0.1', '*.a.test', 'a.test', 'b.localhost']),
                         ['a.test', 'b.localhost'])

    def test_everything_else_is_kept(self):
        for original in (b'', b'\n', b'127.0.0.1 localhost\n', b'127.0.0.1 localhost\r\n\r\n',
                         b'\xef\xbb\xbf# caf\xc3\xa9 \xe9\x85\r\n1.2.3.4 x\r\n', b'1.2.3.4 no-line-break',
                         b'1.2.3.4 x\r\n5.6.7.8 no-line-break'):
            with self.subTest(original=original):
                self.write(original)
                self.hosts.add(['a.test', 'b.test'])
                changed = self.read()
                self.assertTrue(changed.startswith(original))
                self.assertEqual(self.hosts.names(), ['a.test', 'b.test'])
                self.assertEqual(self.read(self.hosts.backup_path), original)
                self.assertTrue(self.hosts.state(['a.test']))
                self.hosts.add(['a.test'])
                self.assertEqual(self.read(), changed)
                self.hosts.remove(['a.test', 'b.test', 'other.test'])
                self.assertEqual(self.read().rstrip(b'\r\n'), original.rstrip(b'\r\n'))

    def test_lines_added_after_the_block_are_kept(self):
        self.write(b'1.1.1.1 one\n')
        self.hosts.add(['a.test'])
        self.write(self.read() + b'2.2.2.2 two\n')
        self.hosts.add(['b.test'])
        self.assertEqual(self.read().decode(), '\n'.join([
            '1.1.1.1 one', START, '127.0.0.1 a.test', '::1 a.test', '127.0.0.1 b.test', '::1 b.test',
            END, '2.2.2.2 two', '']))
        self.hosts.remove(['a.test', 'b.test'])
        self.assertEqual(self.read(), b'1.1.1.1 one\n2.2.2.2 two\n')

    def test_blank_lines_before_the_block_are_kept(self):
        for original in (b'# mine\n\n', b'# mine\r\n\r\n\r\n', b'\n'):
            with self.subTest(original=original):
                self.write(original)
                for name in ('a.test', 'b.test', 'c.test'):
                    self.hosts.add([name])
                    self.assertTrue(self.read().startswith(original + START.encode()))
                self.hosts.remove(['b.test'])
                self.assertTrue(self.read().startswith(original + START.encode()))
                self.hosts.remove(['a.test', 'c.test'])
                self.assertEqual(self.read(), original)

    def test_two_copies_do_not_lose_changes(self):
        self.write(b'')
        copies = [HostsFile(self.hosts.path) for _ in range(4)]  # as separate processes would
        threads = [threading.Thread(target=lambda c=c, i=i: [c.add(['n%d-%d.test' % (i, n)]) for n in range(10)])
                   for i, c in enumerate(copies)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(self.hosts.names()), 40)
        with copies[0]._exclusive(), mock.patch.object(hosts, 'LOCK_TIMEOUT', 0.1):
            with self.assertRaisesRegex(HostsError, 'Another copy'):
                self.hosts.add(['late.test'])

    def test_own_lines_of_the_user(self):
        self.write(b'127.0.0.1 Mine.test # note\n10.0.0.5 there.test\n#127.0.0.1 off.test\n')
        before = self.read()
        self.hosts.add(['mine.test'])
        self.assertEqual(self.read(), before)
        self.assertTrue(self.hosts.state(['mine.test']))
        with self.assertRaisesRegex(HostsError, '10.0.0.5'):
            self.hosts.add(['new.test', 'there.test'])
        self.assertEqual(self.read(), before)
        self.assertFalse(self.hosts.state(['off.test']))
        self.assertIsNone(self.hosts.state(['localhost']))

    def test_conflicts_are_not_shown_as_pointing_here(self):
        self.write(b'')
        self.hosts.add(['a.test'])
        self.assertTrue(self.hosts.state(['a.test']))
        for other in (b'10.0.0.5 a.test\n', b'127.0.0.1 b.test\n10.0.0.5 b.test\n'):
            self.write(self.read() + other)
        self.assertFalse(self.hosts.state(['a.test']))
        self.assertFalse(self.hosts.state(['b.test']))

    def test_nothing_to_remove_needs_no_rights(self):
        self.write(b'127.0.0.1 localhost\n')
        with mock.patch.object(self.hosts, '_exclusive', side_effect=HostsError('denied')):
            self.hosts.remove(['a.test'])
            with self.assertRaises(HostsError):
                self.hosts.add(['a.test'])
        self.assertEqual(os.listdir(self.dir), ['hosts'])

    def test_unexpected_files_are_not_changed(self):
        for data in ((START + '\n').encode(), (END + '\n' + START + '\n').encode(),
                     (START + '\n' + END + '\n').encode() * 2, 'x'.encode('utf-16')):
            self.write(data)
            for change in (self.hosts.add, self.hosts.remove):
                with self.assertRaises(HostsError):
                    change(['a.test'])
            self.assertEqual(self.read(), data)

    def test_reverted_change_is_reported(self):
        self.write(b'x')
        self.hosts._overwrite = lambda data: None  # as antivirus software does
        with self.assertRaisesRegex(HostsError, 'antivirus'):
            self.hosts.add(['a.test'])


if __name__ == '__main__':
    unittest.main()
