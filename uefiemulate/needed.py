# SPDX-License-Identifier: BSD-2-Clause
"""Finds the drivers in an image that a module depends on, and runs them before it"""
import collections
import uuid

from uefiemulate import depex, loader
from uefiemulate.machine import Ending
from uefiemulate.tree import COMBINED_SMM_DRIVER, DXE_DEPEX, DXE_DRIVER, SMM_DEPEX, SMM_DRIVER

A_PRIORI = 'FC510EE7-FFDC-11D4-BD41-0080C73C8881'  # The file with the list of drivers that run before all others
GUID_SIZE = 16
# The kind of expression that a phase looks at, and the kinds of files that it runs
Phase = collections.namedtuple('Phase', 'depex files')
DXE = Phase(DXE_DEPEX, (DXE_DRIVER, COMBINED_SMM_DRIVER))
SMM = Phase(SMM_DEPEX, (SMM_DRIVER, COMBINED_SMM_DRIVER))

# A driver that ran, or that should have. wanted_for is the GUID of the protocol, or '' if it had to come in any case
Driver = collections.namedtuple('Driver', 'guid name wanted_for ending reference', defaults=(None,))


class TooLong(Exception):
    """A driver needs more time than it gets. What it did so far can't stay"""
    def __init__(self, file, driver):
        super().__init__(file, driver)
        self.file, self.driver = file, driver


def expression(file, phase=DXE, log=None):
    """What a File depends on in a phase. A damaged expression counts as none"""
    data = next(iter(file.bodies(phase.depex)), None) if file else None
    try:
        if data is not None:
            depex.guids(data)
            return data
    except ValueError as error:
        if log:
            log('%s: %s' % (file.title, error))
    return None


def guids(file, phase=DXE):
    data = expression(file, phase)
    return depex.guids(data) if data else []


def a_priori(files):
    """The GUIDs of the drivers that run before all others, and whatever they depend on"""
    found = []
    for file in files:
        data = (file.raw or [file.body])[0] if file.guid == A_PRIORI else b''
        found += [str(uuid.UUID(bytes_le=data[at:at + GUID_SIZE])).upper()
                  for at in range(0, len(data) // GUID_SIZE * GUID_SIZE, GUID_SIZE)]
    return list(dict.fromkeys(found))


def candidates(files, guid, installed, first=(), phase=DXE):
    """The Files that could install a protocol, as they know its GUID and don't depend on it. Those with a GUID
    among the first ones come first, in this order. Then come those that need the least besides what is installed, and
    of these the smallest"""
    known, found = uuid.UUID(guid).bytes_le, []
    for file in files:
        if file.kind in phase.files and file.module and known in file.module:
            needs, rank = guids(file, phase), first.index(file.guid) if file.guid in first else len(first)
            if rank < len(first) or guid not in needs:
                found.append((rank, sum(one not in installed for one in needs), len(file.module), len(found),
                              file))
    return [file for *_, file in sorted(found, key=lambda one: one[:4])]


class Needed:
    """The part of a phase that does this. left_out has {File: Driver} of those that took too long before"""
    def _start_needed(self):
        self.ran = {}  # {File: Driver, or None as long as it isn't through}
        self.others = []  # The Drivers in their order
        self.searched = set()  # The GUIDs that somebody looks for, or did
        self.a_priori = a_priori(self.tree.files) if self.tree else []

    def _is_there(self, guid):
        return bool(self._interfaces(guid))

    def _meet(self, file):
        """Gets what a File depends on, as far as that is possible"""
        data = expression(file, self.PHASE, self.lines.append)
        if data is None:
            return
        first = depex.after(data)
        if first:
            self._run_file(self._file(first), '')
        for guid in depex.guids(data):
            if depex.is_met(data, _There(self)):
                break
            self._find(guid, file)

    def _unmet(self, file):
        """The GUIDs that a File depends on and that aren't there, if it can't start without them"""
        data = expression(file, self.PHASE)
        if data is None or file.guid in self.a_priori or depex.is_met(data, _There(self)):
            return []
        return [guid for guid in depex.guids(data) if not self._is_there(guid)]

    def _file(self, guid):
        """The first File with code that has this GUID, or None"""
        return next((file for file in self.tree.files if file.guid == guid and file.module), None)

    def _find(self, guid, wanted_by):
        """Runs one driver after another until one has installed a protocol. For a driver that runs a priori, those in
        front of it in the list have to do"""
        if self._is_there(guid):
            return
        files = self.tree.files
        if wanted_by.guid in self.a_priori:
            before = self.a_priori[:self.a_priori.index(wanted_by.guid)]
            files = [file for file in files if file.guid in before]
        elif guid in self.searched:
            return
        else:
            self.searched.add(guid)
        files = [file for file in candidates(files, guid, _There(self), self.a_priori, self.PHASE)
                 if file not in self.ran]
        for number, file in enumerate(files):
            if self._is_there(guid):
                return
            if number >= self.options.most_candidates:
                self._note_driver(file, Driver(file.guid, file.name, guid, Ending(
                    'limit', 0, 0, 'more than %d drivers could install it' % self.options.most_candidates),
                    file.reference))
                continue
            self._run_file(file, guid)

    def _note_driver(self, file, driver):
        self.ran[file] = driver
        self.others.append(driver)

    def _run_file(self, file, wanted_for):
        """Runs a driver, and before it those that it depends on itself. It runs too if something is missing then"""
        if file is None or file in self.ran or file is self.main.file:
            return
        if file in self.left_out:
            self._note_driver(file, self.left_out[file])
            return
        self.ran[file] = None
        if not self.options.alone:
            self._meet(file)
        ending = self._run_limited(file)
        driver = Driver(file.guid, file.name, wanted_for, ending, file.reference)
        if ending.kind == 'limit':
            raise TooLong(file, driver)
        self._note_driver(file, driver)

    def _run_limited(self, file):
        seconds, self.machine.seconds = self.machine.seconds, self.options.needed_seconds
        try:
            if loader.load(file.module).bits != self.machine.bits:
                return Ending('fault', 0, 0, 'it is for another kind of processor')
            return self._run(self._load(file.guid, file.module, file))
        except loader.DamagedModule as error:
            return Ending('fault', 0, 0, str(error))
        finally:
            self.machine.seconds = seconds


class _There:
    """The protocols that a phase has, for expressions"""
    def __init__(self, phase):
        self._phase = phase

    def __contains__(self, guid):
        return self._phase._is_there(guid)
