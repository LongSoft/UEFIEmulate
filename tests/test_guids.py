# SPDX-License-Identifier: BSD-2-Clause
import re
import unittest

from uefiemulate import guids

HASH = 'C5184932-DBA5-46DB-A5BA-CC0BDA9C1435'
UNKNOWN = '11110000-0000-4000-8000-000000000000'


class Names(unittest.TestCase):
    def test_known(self):
        """The GUID stays whole in front of its name, wherever it is in the line"""
        name = HASH + ' (EfiHashProtocolGuid)'
        for line in ('Installed: protocol %s', 'Notification for %s: returned', 'Made up: PPI %s, used 2 times',
                     '%s', 'Found: protocol %s of the emulator'):
            self.assertEqual(guids.named(line % HASH), line % name)
        self.assertEqual(guids.named('%s, %s' % (HASH, HASH)), '%s, %s' % (name, name))

    def test_others(self):
        """What the list doesn't have, has a name already or is only a part of something else stays as it is"""
        for line in ('Installed: protocol ' + UNKNOWN, 'Ran before: %s (Other): returned 0h' % HASH, 'Port 80h: 55h',
                     'A' + HASH, HASH + '0', HASH + '-1'):
            self.assertEqual(guids.named(line), line)

    def test_list(self):
        """Each line has a GUID in capital letters and a name, in the order of the GUIDs"""
        with open(guids.LIST, encoding='ascii') as file:
            lines = file.read().splitlines()
        for line in lines:
            self.assertRegex(line, r'\A[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12},[!-+\--~]+\Z')
        found = [re.split(',', line)[0] for line in lines]
        self.assertEqual(found, sorted(set(found)))


if __name__ == '__main__':
    unittest.main()
