# SPDX-License-Identifier: BSD-2-Clause
"""Runs an image and its changed copies, and asks for each copy what is different"""
import dataclasses
import time

from uefiemulate import compare, core, report, sec, volumes
from uefiemulate.machine import AllOver

TOO_LATE = compare.Answer(compare.NO_ANSWER, ['the time for all runs was over, and --total-seconds gives them more'],
                          [])
NOTHING_KNOWN = 'Original: nothing is known, as ' + TOO_LATE.reasons[0]
# The SEC code of a changed image can look at the hardware so many times as often as that of the original, or this often
MOST_TIMES, LEAST_LOOKS = 10, 1000000
IDENTICAL = compare.Answer(compare.SAME, ['it is the same as the original'], [])


def answers(runs, copies, has_control):
    """(name, content, Answer, what ran) for each (name, content) of a changed copy, one after another. What ran is None
    if nothing did, and it is never about one of the copies that are only there for the control"""
    for name, content in copies:
        runs.begin()
        where = compare.places(runs.original, content)
        answer, ran = runs.ask(content, where) if where else (IDENTICAL, None)
        is_open = answer.word == compare.SAME or answer.differs and answer.word == compare.NO_ANSWER
        if where and has_control and is_open:
            answer = compare.with_control(answer, runs.original, content, where, lambda *copy: runs.ask(*copy)[0])
        yield name, content, answer, ran


def messages(name, answer):
    """The lines of a stream about a changed image"""
    name = name.encode('utf-8', 'backslashreplace').decode('utf-8')  # A path can have bytes that are no text
    return [report.message(answer.word.replace(' ', '-'), '%s: %s' % (name, answer.word.upper()),
                           'warning' if answer.word == compare.NO_ANSWER else 'info'),
            *(report.message('reason', text) for text in answer.reasons),
            *(report.message('changed-bytes', text) for text in answer.places)]


class ImageRuns:
    """The runs of an image, and of its changed copies. `limit` gives the time when the runs for one more image are
    over, or is None if there is one limit for all"""
    def __init__(self, original, options, log, limit=None):
        self.original = original
        self._options, self._log, self._limit = options, log, limit
        self._first = self._again = None

    def begin(self):
        """Before the first question about a copy"""
        if self._limit:
            self._options = dataclasses.replace(self._options, until=self._limit())


class CoreRuns(ImageRuns):
    """Those of an image's own PEI core. What one of them teaches about the image is known to the next"""
    setup = None

    def start(self, left_out, memory_at):
        """The (Run, Flash) of the original. Raises AllOver, and ValueError if it can't run or a GUID is unknown"""
        known = core.Core(self.original, self._options, self._log).modules()
        self.setup = core.find_setup(self.original, self._options, self._log, left_out, memory_at)
        ran = self._run(self.original)
        self._first = ran[0]
        known |= {guid for guid, _ in self._first.started}  # Also those in packed volumes
        for guid in (*left_out, *([memory_at] if memory_at else [])):
            if guid not in known:
                raise ValueError("%s isn't a module that the core finds in the image" % guid)
        return ran

    def ask(self, content, where):
        """The Answer about an image that differs from the original at these places, and its (Run, Flash) or None"""
        try:
            self._again = self._again or self._run(self.original)[0]
            ran = self._run(content, where)
        except (core.NoCore, volumes.DamagedImage) as error:
            return compare.Answer(compare.NO_ANSWER, [str(error)], []), None
        except AllOver:
            return TOO_LATE, None
        self.setup = core.learned(self.setup, ran[0])._replace(seconds=self.setup.seconds)
        return compare.answer(self._first, self._again, ran[0], where), ran

    def _run(self, content, places=()):
        runner = core.Core(content, self._options, self._log, self.setup, places)
        try:
            return runner.run(), runner.flash
        finally:
            runner.close()


class SecRuns(ImageRuns):
    """Those of an image's SEC code"""
    _setup = None  # The sec.Setup of the original, which the first run finds

    def start(self):
        """The (Run, Flash) of the original. Raises AllOver, and NoSec if it can't run"""
        ran = self._run(self.original)
        self._first = ran[0]
        return ran

    def ask(self, content, where):
        """As that of CoreRuns. A delay on the way to an error can take longer than anybody waits. The number of looks
        at the hardware is the same on each computer, so their end is an answer, and that of the time is none"""
        try:
            self._again = self._again or self._run(self.original)[0]
            ran = self._run(content, reads=[(start, end) for start, end, _ in where],
                            most_looks=max(MOST_TIMES * self._first.looks, LEAST_LOOKS))
        except (sec.NoSec, volumes.DamagedImage) as error:
            return compare.Answer(compare.NO_ANSWER, [str(error)], []), None
        except AllOver:
            return TOO_LATE, None
        return compare.answer_of_sec(self._first, self._again, *ran, where), ran

    def _run(self, content, **more):
        runner = sec.Sec(content, dataclasses.replace(self._options, **more), self._log, self._setup)
        try:
            self._setup = runner.setup
            return runner.run(), runner.flash
        finally:
            runner.close()


class ModuleRuns:
    """The same for a module that runs alone. `found` is what the user named in the original, and `first` its result.
    find(content) gives the same for another image, and run(found, reads, until) its result and the Flash"""
    def __init__(self, found, first, find, run, until, limit=None):
        self.original = found.image
        self._found, self._first, self._find, self._run = found, first, find, run
        self._until, self._limit, self._again = until, limit, None

    def begin(self):
        if self._limit:
            self._until = self._limit()

    def ask(self, content, where):
        """The Answer, and (what the user named, its result, the Flash) or None"""
        began = time.monotonic()
        try:
            found = self._find(content)
            self._until += time.monotonic() - began  # What UEFIExtract takes does not count
            self._again = self._again or self._run(self._found, False, self._until)[0]
            result, flash = self._run(found, [(start, end) for start, end, _ in where], self._until)
        except ValueError as error:
            return compare.Answer(compare.NO_ANSWER, [str(error)], []), None
        return compare.answer_of_module(self._first, self._again, result, flash, where), (found, result, flash)
