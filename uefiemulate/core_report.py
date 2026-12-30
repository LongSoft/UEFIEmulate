# SPDX-License-Identifier: BSD-2-Clause
"""What pei-core tells about the PEI core of an image, as text for people and as a stream in UTEF for programs"""
import collections

from uefiemulate import compare, core, guids, report, sec_report
from uefiemulate.core import IN_FLASH, IN_MEMORY
from uefiemulate.machine import Ending
from uefiemulate.report import MAIN

GUESSED = 'made-up-handoff', 'guess', 'without-guess', 'no-guess'  # Messages about what nobody knows


def as_text(run, setup, missing=None):
    """What the core of the original did, and what was not its own work. `missing` is that of the SEC code before it"""
    lines = ['Original: %d modules started, %s, %s, ended: %s' % (
        len({guid for guid, _ in run.started}), 'memory installed' if run.has_memory else 'no memory',
        compare.boot_mode_text(run.boot_mode), compare.ending_text(run))]
    lines += [text for _, text in (_about_handoff(setup), *sec_report.about_guess(missing))]
    lines += [text for _, text, _ in _changes(run, setup)]
    if run.made_up:
        lines.append('Made up: %d registers and other things, which --log names' % len(run.made_up))
    return '\n'.join(lines)


def as_stream(image, exit_code, ran, missing=None, said=()):
    """`ran` is the (Run, Flash, Setup) of the core, or None if it didn't come to an end. `said` has the messages about
    the whole image. They come before all that the run left, as the end of a stream that is too long is cut off"""
    lines = list(said)
    if ran:
        run, flash, setup = ran
        modules, numbers, rest = _lines(run, flash)
        about = [report.message(code, text, **more) for code, text, guid in _changes(run, setup) for more in
                 [{'module': number} for number in numbers.get(guid, [])] or [{}]]
        before = [report.message(code, text, 'warning' if code in GUESSED else 'info')
                  for code, text in (_about_handoff(setup), *sec_report.about_guess(missing))]
        lines = [*modules, *lines, *before, *about, *rest]
    return report.stream_of(image, lines, exit_code)


def _about_handoff(setup):
    """The (code, sentence) of what the core started with"""
    if setup.form == core.LEFT:
        return 'handoff', 'Handoff: what the SEC code of the image left'
    return 'made-up-handoff', 'Handoff: made up' + (', as ' + setup.why if setup.why else '')


def _changes(run, setup):
    """The (code, text, GUID) for each module that did not run as it is"""
    def named(guid):
        name = run.names.get(guid)
        return '%s %s' % (guids.title(name), guid) if name else guids.named(guid)
    if setup.training:
        text = 'Replaced: %s, by a stand-in that installs memory' % named(setup.training)
        yield 'replaced', text, setup.training
    reasons = dict(setup.reasons)
    for guid in setup.left_out:
        yield 'left-out', 'Left out: %s, as %s' % (named(guid), reasons.get(guid, 'the user wants it')), guid


def _lines(run, flash):
    """The lines of the modules of a run, {GUID: the numbers of the modules with it}, and all other lines"""
    starts = list(dict.fromkeys((guid, source) for (guid, _), source in zip(run.started, run.sources)))
    ids = {start: number for number, start in enumerate(starts, MAIN + 1)}
    numbers = collections.defaultdict(list, {run.core: [MAIN]})
    for (guid, _), number in ids.items():
        numbers[guid].append(number)
    names = {guid: name for guid, name in run.names.items() if len(numbers.get(guid, [])) == 1}
    modules = [_module(names, flash, MAIN, run.core, run.core_file)]
    for (guid, source), number in ids.items():
        where = {place for one, place in zip(run.sources, run.started) if (place[0], one) == (guid, source)}
        modules.append({**_module(names, flash, number, guid, source),
                        'x-starts': [place for place in (IN_FLASH, IN_MEMORY) if (guid, place) in where]})
    owners = numbers.get(run.owner, [])  # Nobody knows which one it was if there are more
    about = {'module': owners[0]} if len(owners) == 1 else {}
    lines = [report.message('ended-in', compare.ending_text(run), **about)]
    lines.append(report.message(*(('memory-installed', 'The core has memory') if run.has_memory else
                                  ('no-memory', 'The core has no memory'))))
    if run.boot_mode is None:
        lines.append(report.message('boot-mode-unknown', 'The core does not say its boot mode at the end', 'warning'))
    else:
        lines.append({'kind': 'state', 'boot_mode': '%#x' % run.boot_mode, 'ignored_writes': run.ignored_writes})
    lines.append(report.call_line('entry', run.ending, run.bits))
    lines += _returns(run, ids)
    lines += report.code_lines([], {}, run.codes, run.codes_left)
    lines += [{'kind': 'made-up', 'text': name, 'times': times} for name, times in run.made_up.items()]
    lines += [{'kind': 'hob', 'number': kind, 'bytes': content.hex()} for kind, content in run.hobs]
    return modules, numbers, lines


def _module(names, flash, number, guid, source):
    """The line of a module. One that only the core has unpacked is at no place that is known. `names` has those of the
    GUIDs that only one module has, as others can have different ones"""
    line = {'kind': 'module', 'id': number, 'role': 'main' if number == MAIN else 'needed'}
    line.update({'x-guid': guid} if source is None else {'item': flash.reference(source)})
    name = names.get(guid)
    if not name and source is not None:
        name = core.file_name(flash.image, flash.file(source), flash.system(source))
    return {**line, 'text': name[:guids.MOST_LETTERS]} if name else line


def _returns(run, ids):
    """A call for each start that came back. Those of one module come back in the order of its starts"""
    left = collections.defaultdict(collections.deque)
    for guid, status in run.returned:
        left[guid].append(status)
    for (guid, _), source in zip(run.started, run.sources):
        if left[guid]:
            ending = Ending('returned', left[guid].popleft(), 0, '')
            yield report.call_line('entry', ending, run.bits, ids[guid, source])
