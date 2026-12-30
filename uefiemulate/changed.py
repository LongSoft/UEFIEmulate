# SPDX-License-Identifier: BSD-2-Clause
"""Runs an image and its changed copies, and asks for each copy what is different"""
import dataclasses
import time

from uefiemulate import compare, core, missing, report, sec, volumes
from uefiemulate.machine import AllOver

TOO_LATE = compare.Answer(compare.NO_ANSWER, ['the time for all runs was over, and --total-seconds gives them more'],
                          [])
NOTHING_KNOWN = 'Original: nothing is known, as ' + TOO_LATE.reasons[0]
# The SEC code of a changed image can look at the hardware so many times as often as that of the original, or this often
MOST_TIMES, LEAST_LOOKS = 10, 1000000
SEARCH_SHARE = 0.5  # Of the time for all runs, which the search for missing values can take
MOST_LOOPS = 50  # Places where runs of SEC code were in an endless loop, and the next ones look for it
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
    """Those of an image's own PEI core, which starts with what the SEC code of the same image left, if that comes so
    far. What one of them teaches about the image is known to the next. The options are those of sec"""
    setup = None

    def __init__(self, original, options, log, limit=None):
        super().__init__(original, options, log, limit)
        self._sec, self._handoff = SecRuns(original, options, log, limit, goes_on=True), None

    @property
    def missing(self):
        """The Missing of the SEC code, if the core starts with what that left"""
        return self._sec.missing if self.setup and self.setup.form == core.LEFT else None

    def begin(self):
        super().begin()
        self._sec.begin()

    def start(self, left_out, memory_at):
        """The (Run, Flash) of the original. Raises AllOver, and ValueError if it can't run or a GUID is unknown"""
        try:
            run, _ = self._sec.start()
            self._handoff = run.handoff
            why = 'the SEC code ' + ('has its stack in no memory' if run.core else compare.no_hand_over(run))
            if self._handoff:
                core.Core(self.original, self._options, self._log, handoff=self._handoff)
        except (sec.NoSec, core.NoCore) as error:
            self._handoff, why = None, str(error)
        known = core.Core(self.original, self._options, self._log, handoff=self._handoff).modules()
        self.setup = core.find_setup(self.original, self._options, self._log, left_out, memory_at, self._handoff)
        if not self._handoff:
            self.setup = self.setup._replace(why=why)
        ran = self._run(self.original, handoff=self._handoff)
        self._first = ran[0]
        known |= {guid for guid, _ in self._first.started}  # Also those in packed volumes
        for guid in (*left_out, *([memory_at] if memory_at else [])):
            if guid not in known:
                raise ValueError("%s isn't a module that the core finds in the image" % guid)
        return ran

    def ask(self, content, where):
        """The Answer about an image that differs from the original at these places, and its (Run, Flash) or None"""
        before, sec_run = None, None
        if self.setup.form == core.LEFT:
            before, ran = self._sec.ask(content, where)
            if not ran or not ran[0].handoff:
                return before, None
            sec_run = ran[0]
        try:
            self._again = self._again or self._run(self.original, handoff=self._handoff)[0]
            run, flash = self._run(content, where, sec_run and sec_run.handoff)
        except (core.NoCore, volumes.DamagedImage) as error:
            return self._without_core(compare.Answer(compare.NO_ANSWER, [str(error)], []), before), None
        except AllOver:
            return self._without_core(TOO_LATE, before), None
        self.setup = core.learned(self.setup, run)._replace(seconds=self.setup.seconds)
        if sec_run:
            run = compare.with_reads_of_sec(run, sec_run, flash, where)
        answer = compare.answer(self._first, self._again, run, where)
        return compare.with_sec(answer, before) if before else answer, (run, flash)

    @staticmethod
    def _without_core(answer, before):
        """The Answer for a changed image whose core didn't run, where the SEC code can say enough by itself"""
        return compare.with_sec(answer._replace(places=before.places), before) if before else answer

    def _run(self, content, places=(), handoff=None):
        """With another setup than one for what the SEC code left, the handoff makes no difference"""
        handoff = handoff if self.setup.form == core.LEFT else None
        runner = core.Core(content, self._options, self._log, self.setup, places, handoff)
        try:
            return runner.run(), runner.flash
        finally:
            runner.close()


class SecRuns(ImageRuns):
    """Those of an image's SEC code"""
    _setup = None  # The sec.Setup of the original, which the first run finds
    missing = None  # A Missing if the original doesn't hand over by itself. All runs have its values then

    def __init__(self, original, options, log, limit=None, goes_on=False):
        """`goes_on` says that the PEI core runs with what the SEC code left, so nobody has to look at that here"""
        super().__init__(original, options, log, limit)
        self._goes_on = goes_on

    def start(self):
        """The (Run, Flash) of the original. Raises AllOver, and NoSec if it can't run"""
        self._first, flash = self._run(self.original)
        if not self._first.core and self._first.ending.kind != 'limit':
            now = time.monotonic()
            until = now + (self._options.until - now) * SEARCH_SHARE
            self.missing, self._first = missing.find(
                lambda values, **limits: self._run(self.original, until=until, **limits, **self._with(values))[0],
                self._first, self._options.seconds)
            self._options = dataclasses.replace(self._options, **self._with(self.missing.values))
        return self._first, flash

    def _with(self, values):
        """The options that give registers these values"""
        found = {}
        for kind, number, value in values:
            found.setdefault(kind, dict(getattr(self._options, kind)))[number] = value
        return found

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
        return compare.answer_of_sec(self._first, self._again, *ran, where, self._goes_on), ran

    def _run(self, content, **more):
        runner = sec.Sec(content, dataclasses.replace(self._options, **more), self._log, self._setup)
        try:
            self._setup = runner.setup
            run, loops = runner.run(), runner.setup.loops
            if run.ending.kind in ('loop', 'waits') and run.ending.address not in loops and len(loops) < MOST_LOOPS:
                self._setup = runner.setup._replace(loops=(*loops, run.ending.address))
            return run, runner.flash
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
