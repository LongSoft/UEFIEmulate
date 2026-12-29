# SPDX-License-Identifier: BSD-2-Clause
"""What pei-core prints for programs: a stream in UTEF for the original, and one for each changed image"""
import collections

from uefiemulate import compare, core, report, utef
from uefiemulate.core import IN_FLASH, IN_MEMORY
from uefiemulate.guids import MOST_LETTERS
from uefiemulate.machine import Ending
from uefiemulate.report import MAIN

EXITS = {report.RETURNED: 'done'}  # Any other end is another word
CODES = {compare.SAME: 'same', compare.DIFFERENT: 'different', compare.NO_ANSWER: 'no-answer'}


def stream(image, exit_code, ran, messages):
    """`ran` is the (Run, Flash) of the core, or None if it didn't come to an end. `messages` has the (code, text, GUID)
    of what else there is to say, with '' if it is about no module. They come before all that the run left, as the end
    of a stream that is too long is cut off"""
    lines, numbers, rest = _lines(*ran) if ran else ([], {}, [])
    for code, text, guid in messages:
        level = 'warning' if code == CODES[compare.NO_ANSWER] else 'info'
        lines += [report.message(code, text, level, **about) for about in
                  [{'module': number} for number in numbers.get(guid, [])] or [{}]]
    lines += rest
    end = {'kind': 'end', 'exit': EXITS.get(exit_code, report.WORDS[report.ENDED_OTHERWISE]), 'exit_code': exit_code}
    return utef.write(report.start_line(report.described(image)), lines, end)


def about_answer(name, answer):
    """The messages about a changed image"""
    name = name.encode('utf-8', 'backslashreplace').decode('utf-8')  # A path can have bytes that are no text
    return [(CODES[answer.word], '%s: %s' % (name, answer.word.upper()), ''),
            *(('reason', text, '') for text in answer.reasons),
            *(('changed-bytes', text, '') for text in answer.places)]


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
    return {**line, 'text': name[:MOST_LETTERS]} if name else line


def _returns(run, ids):
    """A call for each start that came back. Those of one module come back in the order of its starts"""
    left = collections.defaultdict(collections.deque)
    for guid, status in run.returned:
        left[guid].append(status)
    for (guid, _), source in zip(run.started, run.sources):
        if left[guid]:
            ending = Ending('returned', left[guid].popleft(), 0, '')
            yield report.call_line('entry', ending, run.bits, ids[guid, source])
