import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import wal_placement as wal


class Placement(unittest.TestCase):
    def setUp(self):
        self.rows = {str(p): {key: [[cost] * wal.COUNT for _ in range(wal.ROUNDS * len(wal.SIZES))]
                              for key, cost in [('a', 100), ('b', 200), ('c', 300)]}
                     for p in wal.PERIODS_US}

    def test_a_burst_winner_can_lose_at_low_rate(self):
        self.rows['1000']['a'][1][0] = 100000
        assignment, _ = wal.placement(self.rows, ['a', 'b'])
        self.assertEqual('b', assignment['wal'])
        self.assertEqual({'a', 'b', 'c'}, set(assignment.values()))

    def test_ineligible_device_never_hosts_wal(self):
        self.assertEqual('b', wal.placement(self.rows, ['b', 'c'])[0]['wal'])

    def test_incomplete_measurements_rejected(self):
        self.rows['500']['b'][0].pop()
        with self.assertRaises(ValueError):
            wal.placement(self.rows, ['a', 'b'])

    def test_same_filesystem_rejected(self):
        with self.assertRaises(ValueError):
            wal.probe(dict.fromkeys('abc', Path('.')), ['a'])

    def test_real_sync_and_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(wal.os, 'fdatasync', wraps=wal.os.fdatasync) as sync:
                self.assertEqual(16, len(wal.trial(tmp, count=16, period_us=500)))
                self.assertEqual(16, sync.call_count)
            with patch.object(wal.os, 'pread', return_value=b''):
                with self.assertRaises(IOError):
                    wal.trial(tmp, count=1)


if __name__ == '__main__':
    unittest.main()
