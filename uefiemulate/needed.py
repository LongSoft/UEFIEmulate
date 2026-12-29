# SPDX-License-Identifier: BSD-2-Clause
"""Finds the drivers in an image that a module depends on, and runs them before it"""
import collections
import uuid

from uefiemulate import depex, loader
from uefiemulate.machine import AllOver, Ending, NoMemory, TooManyPlaces, is_all_over
from uefiemulate.tree import COMBINED_SMM_DRIVER, DXE_DEPEX, DXE_DRIVER, SMM_DEPEX, SMM_DRIVER

A_PRIORI = 'FC510EE7-FFDC-11D4-BD41-0080C73C8881'  # The file with the list of drivers that run before all others
GUID_SIZE = 16
MOST_NESTED_DRIVERS = 100  # Drivers that each need the next one, one behind the other. Deeper, they are not run
# The kind of expression that a phase looks at, the kinds of files that it runs, and the phases whose protocols its
# drivers can depend on too
Phase = collections.namedtuple('Phase', 'depex files others', defaults=((),))
DXE = Phase(DXE_DEPEX, (DXE_DRIVER, COMBINED_SMM_DRIVER))
SMM = Phase(SMM_DEPEX, (SMM_DRIVER, COMBINED_SMM_DRIVER), (DXE,))

# A driver that ran, or that should have. wanted_for is the GUID of the protocol, or '' if it had to come in any case
Driver = collections.namedtuple('Driver', 'guid name wanted_for ending reference', defaults=(None,))


class TooLong(Exception):
    """A driver needs more time than it gets. What it did so far can't stay"""
    def __init__(self, key, driver):
        super().__init__(key, driver)
        self.key, self.driver = key, driver


def expression(file, phase=DXE):
    """What a File depends on in a phase, or None, and what is wrong with it, or ''. A damaged expression counts as
    none, and one past a limit is there for its names only"""
    data = next(iter(file.bodies(phase.depex)), None) if file else None
    try:
        limit = depex.about(data).limit if data is not None else ''
        return data, limit and 'the dependency expression ' + limit
    except ValueError as error:
        return None, str(error)


def guids(file, phase=DXE):
    data, _ = expression(file, phase)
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
    """The part of a phase that does this. left_out has {(File, Phase): Driver} of those that took too long before"""
    def _start_needed(self):
        self.ran = {}  # {(File, Phase): Driver, or None as long as it isn't through}
        self.not_run = {}  # {(File, Phase): Driver} of those past a limit. They can still run for another protocol
        self.others = []  # The Drivers in their order
        self.searched = set()  # The (GUID, Phase) that somebody looks for, or did
        self.nested = 0  # How many drivers are being checked for their dependencies now, one behind the other
        self.a_priori = a_priori(self.tree.files) if self.tree else []

    def _is_there(self, guid, _phase):
        """Whether drivers of a phase can get this protocol"""
        return bool(self._interfaces(guid))

    def _meet(self, file, phase):
        """Gets what a File depends on in a phase, as far as that is possible"""
        data, problem = expression(file, phase)
        if problem:
            self.lines.append('%s: %s' % (file.title, problem))
        if data is None or problem:
            return
        first = depex.after(data)
        if first:
            self._run_file(self._file(first), '', phase)
        checked = None
        for guid in depex.guids(data):
            if checked != len(self.ran):  # Only a driver that ran can have changed what is there
                checked = len(self.ran)
                if depex.is_met(data, _There(self, phase)):
                    break
            self._find(guid, file, phase)

    def _unmet(self, file):
        """The GUIDs that a File depends on and that aren't there, if it can't start without them, and why it would not
        start in any case, or ''"""
        data, problem = expression(file, self.PHASE)
        if file.guid in self.a_priori or data is None and not problem:
            return [], ''
        if data is None or not problem and depex.is_met(data, _There(self, self.PHASE)):
            return [], problem
        names = [guid for guid in depex.guids(data) if not self._is_there(guid, self.PHASE)]
        return names, problem if names or problem else 'the dependency expression is false, and no protocol is missing'

    def _file(self, guid):
        """The first File with code that has this GUID, or None"""
        return next((file for file in self.tree.files if file.guid == guid and file.module), None)

    def _phase_of(self, file):
        """The one that a File runs in if nobody says which"""
        return next((phase for phase in (self.PHASE, *self.PHASE.others) if file.kind in phase.files), self.PHASE)

    def _find(self, guid, wanted_by, phase):
        """Runs one driver after another until one has installed a protocol. For a driver that runs a priori, those in
        front of it in the list have to do"""
        if self._is_there(guid, phase):
            return
        files = self.tree.files
        if wanted_by.guid in self.a_priori:
            before = self.a_priori[:self.a_priori.index(wanted_by.guid)]
            files = [file for file in files if file.guid in before]
        elif (guid, phase) in self.searched:
            return
        else:
            self.searched.add((guid, phase))
        with self._checks_for(False):  # This is only about the drivers, whoever needs one
            found = [(file, one) for one in (*phase.others, phase)
                     for file in candidates(files, guid, _There(self, one), self.a_priori, one)]
        for number, (file, one) in enumerate(pair for pair in found if pair not in self.ran):
            if self._is_there(guid, phase):
                return
            if number >= self.options.most_candidates:
                self._leave_out((file, one), guid, 'more than %d drivers could install it' %
                                self.options.most_candidates)
                continue
            self._run_file(file, guid, one)

    def _note_driver(self, key, driver):
        if key in self.not_run:
            self.others.remove(self.not_run.pop(key))
        self.ran[key] = driver
        self.others.append(driver)

    def _leave_out(self, key, wanted_for, reason):
        """Lists a driver that is past a limit, one time"""
        if key not in self.not_run:
            file, _ = key
            self.not_run[key] = Driver(file.guid, file.name, wanted_for, Ending('limit', 0, 0, reason), file.reference)
            self.others.append(self.not_run[key])

    def _run_file(self, file, wanted_for, phase):
        """Runs a driver, and before it those that it depends on itself. It runs too if something is missing then"""
        key = file, phase
        if file is None or key in self.ran or file is self.main.file and phase == self.PHASE:
            return
        if key in self.left_out:
            self._note_driver(key, self.left_out[key])
            return
        if self.nested >= MOST_NESTED_DRIVERS:
            self._leave_out(key, wanted_for, 'its dependencies are nested more than %d deep' % MOST_NESTED_DRIVERS)
            return
        data, problem = expression(file, phase)
        if data is not None and problem:
            self._leave_out(key, wanted_for, problem)
            return
        self.ran[key] = None
        self.nested += 1
        try:
            if not self.options.alone:
                self._meet(file, phase)
            ending = self._run_limited(file, phase)
        finally:
            self.nested -= 1
        driver = Driver(file.guid, file.name, wanted_for, ending, file.reference)
        if is_all_over(ending):
            raise AllOver(ending)
        if ending.kind == 'limit':
            raise TooLong(key, driver)
        self._note_driver(key, driver)

    def _run_limited(self, file, phase):
        seconds, self.machine.seconds = self.machine.seconds, self.options.needed_seconds
        try:
            if loader.load(file.module).bits != self.machine.bits:
                return Ending('fault', 0, 0, 'it is for another kind of processor')
            return self._run(self._load(file.guid, file.module, file, phase))
        except (loader.DamagedModule, TooManyPlaces) as error:
            return Ending('fault', 0, 0, str(error))
        except NoMemory as error:
            return Ending('fault', 0, 0, 'no memory is left for %s' % error)
        finally:
            self.machine.seconds = seconds


class _There:
    """The protocols that the drivers of a phase can get, for expressions. Each is looked up one time"""
    def __init__(self, runner, phase):
        self._runner, self._phase, self._known = runner, phase, {}

    def __contains__(self, guid):
        if guid not in self._known:
            self._known[guid] = self._runner._is_there(guid, self._phase)
        return self._known[guid]
