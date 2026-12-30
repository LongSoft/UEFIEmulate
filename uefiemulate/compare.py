# SPDX-License-Identifier: BSD-2-Clause
"""What an image's own PEI core does with a changed image, beside what it does with the original"""
import bisect
import collections
import uuid

from uefiemulate import guids, hobs, report
from uefiemulate.board import GIVEN_UP
from uefiemulate.machine import PAGE

SAME, DIFFERENT, NO_ANSWER = 'same', 'different', 'no answer'
MOST_PLACES, NEAR = 32, 0x40  # Places with changed bytes, and how many bytes can be between two of one place
PIECE = 0x1000  # Bytes that are compared at once
MOST_NAMED = 5  # Modules, HOBs and so on that are named for one reason
MOST_LINES = 10  # Lines of a result that are not the same
BOOT_MODES = {0: 'normal', 0x11: 'waking up from S3', 0x12: 'update of the flash', 0x20: 'recovery'}

# word is one of the three above. reasons are the sentences that say why, and places those about the changed bytes.
# differs says whether anything but the bytes was another than with the original, or is None if nobody knows
Answer = collections.namedtuple('Answer', 'word reasons places differs', defaults=(None,))
# Where two images differ, with a 1 in changed for each byte that is another one
Place = collections.namedtuple('Place', 'start end changed')
# What modules that ran alone read of the changed places, in the form of a core.Run
Readers = collections.namedtuple('Readers', 'reads core names')
Read = collections.namedtuple('Read', 'done copied by is_visible')
SEC_CODE = 'the SEC code'  # Its name, and what stands in the place of a GUID for it
MODULE = 'module'  # In the place of the GUID of a core, as there is none
ONLY_NOW = 'only now: '  # Before a line that only the result for the changed image has
# How the lines of a result begin that say which way a module took. The others can only come from other data
WAYS = 'Ended', 'Notification', 'Ran before', 'Status code', 'Port', 'Boot mode', 'Installed'


def places(first, second):
    """The Places where two images of one size differ. Many of them become a few larger ones"""
    found = []
    for piece in range(0, len(first), PIECE):
        one, two = first[piece:piece + PIECE], second[piece:piece + PIECE]
        if one != two:
            for at in (piece + i for i, (a, b) in enumerate(zip(one, two)) if a != b):
                if found and at - found[-1][1] < NEAR:
                    found[-1][1] = at + 1
                else:
                    found.append([at, at + 1])
    if len(found) > MOST_PLACES:
        gaps = sorted(range(1, len(found)), key=lambda i: found[i - 1][1] - found[i][0])  # The largest gaps first
        starts = [0, *sorted(gaps[:MOST_PLACES - 1]), len(found)]
        found = [(found[a][0], found[b - 1][1]) for a, b in zip(starts, starts[1:])]
    return [Place(start, end, bytes(a != b for a, b in zip(first[start:end], second[start:end])))
            for start, end in found]


def answer(original, again, changed, where):
    """The Answer for a changed image. The first two runs are of the original, both with the same setup, and the third
    is of the changed one. `where` is what places() gave for the two images"""
    about, all_read = _about_places(changed, where)
    late = next((run for run in (original, again, changed) if run.ending.kind == 'limit'), None)
    if late:
        reason = 'the time of a run was over, and --seconds gives it more: ' + late.ending.reason
        return Answer(NO_ANSWER, [reason], about)
    if not original.started:
        return Answer(NO_ANSWER, ['the core of the original starts no module'], about)
    if _ways(original, again) or _traces(original, again):
        return Answer(NO_ANSWER, ['the runs of the original are not the same twice'], about)
    if changed.core_file != original.core_file:
        reason = 'its core is not the one of the original, which can not be found any more'
        return Answer(NO_ANSWER, [reason], about)
    if changed.volumes != original.volumes:
        reason = 'its volumes with modules are not those of the original, and nobody knows what the core would be told'
        return Answer(NO_ANSWER, [reason], about)
    ways = _ways(original, changed)
    given_up = next((run for run in (original, changed) if run.ending.kind == GIVEN_UP), None)
    if ways and given_up and _is_beginning(original, changed):
        who = 'the original' if given_up is original else 'it'
        return Answer(NO_ANSWER, ['%s was given up: %s' % (who, given_up.ending.reason),
                                  'up to there both went the same way'], about)
    if ways:
        return Answer(DIFFERENT, ways, about, True)
    traces = _traces(original, changed)
    if traces:
        return Answer(NO_ANSWER, traces + ['that can be a verdict, or only come from the other data'], about, True)
    if changed.boot_mode is None:
        return Answer(NO_ANSWER, ['the core does not say its boot mode at the end'], about)
    if not all_read:
        return Answer(NO_ANSWER, ['all goes on as before, but no module read all of the changed bytes'], about, False)
    return Answer(SAME, [], about, False)


def answer_of_module(original, again, changed, flash, where):
    """The same for the results of a module that ran alone. `flash` is that of the changed image"""
    names = {'': 'the module', **{one.guid: one.name for one in changed.drivers}}
    about, all_read = _about_places(Readers([_read_of(place, changed.reads, flash) for place in where], MODULE, names),
                                    where)
    late = next((ending for result in (original, again, changed) for ending in _endings(result)
                 if ending.kind == 'limit'), None)
    if late:
        return Answer(NO_ANSWER, ['the time of a run was over, and --seconds gives it more: ' + late.reason], about)
    if any(_other_lines(original, again)):
        return Answer(NO_ANSWER, ['the runs of the original are not the same twice'], about)
    ways, traces = _other_lines(original, changed)
    if ways:
        return Answer(DIFFERENT, ways, about, True)
    if traces:
        return Answer(NO_ANSWER, traces + ['that can be a verdict, or only come from the other data'], about, True)
    if not all_read:
        return Answer(NO_ANSWER, ['all goes on as before, but not all of the changed bytes were read'], about, False)
    return Answer(SAME, [], about, False)


def answer_of_sec(original, again, changed, flash, where, goes_on=False):
    """The same for three runs of SEC code. Only code that hands over to the PEI core has come to a good end. If the
    core `goes_on` with what they left, its run shows what a difference there means"""
    about, all_read = _about_places(Readers([_read_of(place, changed.reads, flash) for place in where], MODULE,
                                            {'': SEC_CODE}), where)
    late = next((run for run in (original, again, changed) if run.ending.kind == 'limit'), None)
    if late:
        reason = 'the time of a run was over, and --seconds gives it more: ' + late.ending.reason
        return Answer(NO_ANSWER, [reason], about)
    if not original.core:
        return Answer(NO_ANSWER, ['the SEC code of the original ' + no_hand_over(original)], about)
    if _sec_ways(original, again) or _sec_traces(original, again, goes_on):
        return Answer(NO_ANSWER, ['the runs of the original are not the same twice'], about)
    if changed.ending.kind == GIVEN_UP and not _goes_another_way(original, changed):
        return Answer(NO_ANSWER, ['it ' + no_hand_over(changed), 'up to there it went the way of the original'], about)
    ways, traces = _sec_ways(original, changed), _sec_traces(original, changed, goes_on)
    if ways:
        return Answer(DIFFERENT, ways, about, True)
    stack, others = ([], []) if goes_on else _other_memory(original, again, changed)
    if others:
        traces.append('something else is in memory for the PEI core, at ' + _span(stack + others))
    if traces:
        return Answer(NO_ANSWER, traces + ['that can be a verdict, or only come from the other data'], about, True)
    if not all_read:
        return Answer(NO_ANSWER, ['all goes on as before, but not all of the changed bytes were read'], about, False)
    reasons = ['only below the stack something else is in memory, at %s, which is mostly what calls left there' %
               _span(stack)] if stack else []
    return Answer(SAME, reasons, about, False)


def with_reads_of_sec(run, sec_run, flash, where):
    """The core.Run of a changed image, with what its SEC code read of the changed places before"""
    found = []
    for place, read in zip(where, run.reads):
        before = _read_of(place, sec_run.reads, flash)
        done = bytes(a | b for a, b in zip(before.done, read.done))
        found.append(read._replace(done=done, by=(*([SEC_CODE] if before.by else []), *read.by)))
    return run._replace(reads=found, names={**run.names, SEC_CODE: SEC_CODE})


def with_sec(answer, before):
    """The Answer for a changed image whose core ran with what its SEC code left, after the one for that code. Only a
    difference on the way counts there"""
    reasons = ['in the SEC code: ' + reason for reason in before.reasons]
    if before.word == DIFFERENT:
        return answer._replace(word=DIFFERENT, differs=True,
                               reasons=reasons + (answer.reasons if answer.word == DIFFERENT else []))
    if answer.word == DIFFERENT or before.differs is False:
        return answer
    if answer.word == NO_ANSWER and answer.differs is None:  # The run of the core has no result to look at
        return answer._replace(reasons=reasons + answer.reasons)
    return answer._replace(word=NO_ANSWER, differs=before.differs or answer.differs,
                           reasons=reasons + (answer.reasons if answer.differs else []))


def with_control(answer, original, content, where, ask):
    """The Answer for a changed image that takes no other way, after a control: a run with a damaged byte for each
    changed place. `content` is that of the changed image, and ask(content, places) gives the Answer for another one.
    SAME stays only if each damaged byte is noticed. As the changed bytes made no difference at all, any difference
    counts, also one in a HOB. If they did make one, only another way counts, and there is one more reason then, but
    still no answer"""
    is_same, lines, found = answer.word == SAME, [], []
    for place in where:
        damaged_content, at = damaged(original, content, place)
        one = ask(damaged_content, where)  # The same bytes as before are not those of the original
        found.append(one.differs if is_same else one.word == DIFFERENT)
        reason = next((line for line in one.reasons if line.startswith(ONLY_NOW)), ''.join(one.reasons[:1]))
        what = ' is noticed: ' + reason if found[-1] else ': ' + reason if one.differs is None else \
            ' is not noticed' if is_same else ' leads to no other way'
        lines.append('a damaged byte at %Xh' % at + what)
    answer = answer._replace(places=answer.places + lines)
    if not is_same:
        more = ['but each damaged byte makes it go another way, and this image does not'] if all(found) else []
        return answer._replace(reasons=answer.reasons + more)
    if all(found):
        return answer
    reason = 'not every damaged byte is noticed, so maybe nobody checks the changed ones' if False in found else \
        'the control has no answer for each place'
    return Answer(NO_ANSWER, ['it is the same, but ' + reason], answer.places)


def damaged(original, changed, place):
    """(a copy of the changed image, where it has another byte): the first changed one of a place, with a value that
    neither of the images has there"""
    at = place.start + place.changed.index(1)
    value = next(value for value in (changed[at] ^ 0xFF, changed[at] ^ 0x0F) if value != original[at])
    return changed[:at] + bytes([value]) + changed[at + 1:], at


def _endings(result):
    """Those of all that ran"""
    return [result.ending, *(one[1] for one in (*result.notifications, *result.notifications_before)),
            *(one.ending for one in result.drivers)]


def _read_of(place, reads, flash):
    """The Read of a place in the image"""
    size = place.end - place.start
    done, by = bytearray(size), []
    for at, length, who in reads:
        first, last = max(at - place.start, 0), min(at + length - place.start, size)
        if first < last:
            done[first:last] = bytes([1]) * (last - first)
            if who not in by and any(place.changed[first:last]):
                by.append(who)
    return Read(bytes(done), bytes(size), by, bool(by) or flash.address_of(place.start, size) is not None)


def _other_lines(original, changed):
    """Two lists of sentences about the lines that only one of the results has: those about the way that the module
    took, and the others"""
    before, now = (collections.Counter(_lines_of(result)) for result in (original, changed))
    found = [('no longer: ', line) for line in before - now] + [(ONLY_NOW, line) for line in now - before]
    lists = [], []
    for word, line in found:
        lists[not line.startswith(WAYS)].append(word + line)
    return tuple(lines[:MOST_LINES] + (['%d more lines are different' % (len(lines) - MOST_LINES)]
                                       if len(lines) > MOST_LINES else []) for lines in lists)


def _lines_of(result):
    """Without what is read, and without how often a module looked at registers, as one that waits does that for some
    time. But with all of each HOB"""
    text = report.as_text(result._replace(reads=None, made_up=dict.fromkeys(result.made_up, 1),
                                          made_up_before=dict.fromkeys(result.made_up_before, 1)))
    lines = [line for line in text.split('\n') if not line.startswith(report.LEFT_BEFORE)]
    return lines + [guids.named(line) for line in report.hobs_before_text(result)]


def _about_places(run, where):
    """(a sentence about each place, whether modules read all changed bytes)"""
    lines, all_read = [], True
    for (start, end, changed), read in zip(where, run.reads):
        count = sum(changed)
        done = sum(a & b for a, b in zip(changed, read.done))
        others = sum(a & b & ~c for a, b, c in zip(changed, read.copied, read.done))
        all_read = all_read and done == count
        line = '%d changed byte%s at %Xh' % (count, '' if count == 1 else 's', start)
        if end - start > 1:
            line += ' to %Xh' % end
        # The core and unknown code are no modules
        no_modules = [name for guid, name in ((run.core, 'the core'), (None, 'unknown code')) if guid in read.by]
        if not read.is_visible:
            line += ', at no address'
        elif not done and not others:
            line += ', read by nobody'
        elif not done:
            line += ', read only by ' + ' and '.join(no_modules)
        else:
            line += ', of which %d were read, by ' % done if done < count else ', read by '
            line += _listed([name_of(run, guid) for guid in read.by if guid not in (None, run.core)])
            if others:
                line += ', and %d only by %s' % (others, ' and '.join(no_modules))
        lines.append(line)
    return lines, all_read


def _listed(names):
    more = len(names) - MOST_NAMED
    return ', '.join(names[:MOST_NAMED]) + (' and %d more' % more if more > 0 else '')


def name_of(run, guid):
    """The name that the image gives to a file, or else its GUID"""
    name = run.names.get(guid)
    return guids.title(name) if name else guids.named(guid)


def boot_mode_text(mode):
    if mode is None:
        return 'no boot mode'
    return 'boot mode %Xh' % mode + (' (%s)' % BOOT_MODES[mode] if mode in BOOT_MODES else '')


def ending_text(run):
    """How a run ended, and in whose code"""
    where = name_of(run, run.owner) if run.owner else 'unknown code'
    return '%s in %s, %s' % (run.ending.kind, where, run.ending.reason or 'with %Xh' % run.ending.value)


def _is_beginning(original, changed):
    """Whether the longer one of two runs begins as the shorter one, as far as that came"""
    return all(a == b for name in ('started', 'returned', 'codes')
               for a, b in zip(getattr(original, name), getattr(changed, name)))


def _ways(original, changed):
    """The sentences that say how the two runs went different ways"""
    found = []
    if changed.boot_mode != original.boot_mode and None not in (changed.boot_mode, original.boot_mode):
        found.append('%s instead of %s' % (boot_mode_text(changed.boot_mode),
                                           boot_mode_text(original.boot_mode).replace('boot mode ', '')))
    if changed.has_memory != original.has_memory:
        found.append('the core has %s memory' % ('now' if changed.has_memory else 'no'))
    found += _other_modules(original, changed)
    found += _other_codes(original, changed)
    is_elsewhere = None not in (changed.owner, original.owner) and changed.owner != original.owner
    if changed.ending.kind != original.ending.kind or is_elsewhere:
        where = name_of(changed, changed.owner) if changed.owner else 'unknown code'
        found.append('it ends in %s with a %s: %s' % (where, changed.ending.kind, changed.ending.reason))
    return found


def no_hand_over(run):
    """The rest of a sentence about SEC code that ended another way. The reason of a fault has the address"""
    where = '' if run.ending.kind == 'fault' else ', at %Xh' % run.ending.address
    how = 'has not handed over to the PEI core yet' if run.ending.kind == GIVEN_UP else (
        'does not hand over to the PEI core')
    return '%s: %s%s' % (how, run.ending.reason, where)


def writes_text(writes):
    return ', '.join('%Xh to %s' % (value, name) for name, value in writes)


def _sec_ways(original, changed):
    """The sentences that say how the SEC code went another way"""
    found = []
    if not changed.core and original.core:
        found.append('it ' + no_hand_over(changed))
        at = next((i for i, (a, b) in enumerate(zip(original.writes, changed.writes)) if a != b),
                  min(len(original.writes), len(changed.writes)))
        new = len(changed.writes) + getattr(changed.writes, 'left', 0) - at
        if new and changed.last:
            found.append('before that it writes ' + writes_text(changed.last[-new:]))
    elif (changed.core, changed.ending.kind, changed.ending.address) != (
            original.core, original.ending.kind, original.ending.address):
        found.append('it hands over to %s at %Xh instead of %s at %Xh' % (
            name_of(changed, changed.core), changed.ending.address,
            name_of(original, original.core), original.ending.address))
    codes = _other_codes(original, changed)
    if not codes and changed.core and changed.all_codes != original.all_codes:
        codes = ['port 80h shows other codes after the first %d' % len(original.codes)]
    return found + codes


def _goes_another_way(original, changed):
    """Whether SEC code did something that the original didn't do, before nobody waited for its end any more. Only other
    codes and writes to other registers say so. Other values can come from the other data"""
    end = len(changed.way)
    return end > len(original.way) or end > 0 and changed.way[end - 1] != original.way[end - 1]


def _sec_traces(original, changed, goes_on):
    """What SEC code did besides, and what the PEI core finds in the processor, if nobody sees what it does with that"""
    found = []
    for run, other, text in ((changed, original, 'code runs that did not run before'),
                             (original, changed, 'code does not run any more')):
        places = list(_only_in(run.code, other.code))
        if places:
            found.append('%s, first at %Xh' % (text, min(places)))
    before, now = ({} if goes_on else {'ESP': run.stack, **run.registers} for run in (original, changed))
    names = [name for name in before if before[name] != now[name]]
    if names:
        found.append('the PEI core finds something else in register ' + _listed(names))
    return found + _other_writes(original, changed)


def _other_memory(original, again, changed):
    """The addresses where the two runs left something else in memory, below the stack as far as calls came there, and
    the first and the last one in all other memory. What is not even the same in both runs of the original says nothing.
    Neither does a changed byte of the image that is in memory, as long as no code wrote there"""
    below = range(max(original.lowest, changed.lowest), original.stack)

    def differing(page):
        old, twice, now = (run.left.get(page) or run.before(page) for run in (original, again, changed))
        if old == now:
            return []
        first_old, first_now = original.before(page), changed.before(page)
        return [page + at for at in range(PAGE) if old[at] != now[at] and old[at] == twice[at] and
                (old[at], now[at]) != (first_old[at], first_now[at])]

    def first(pages, choose):
        """Of the other memory, from one end on. There can be a lot of it"""
        found = ([at for at in differing(page) if at not in below] for page in pages)
        return next(([choose(one)] for one in found if one), [])

    pages = sorted({*original.left, *changed.left})
    stack = [at for page in pages if page < below.stop and below.start < page + PAGE
             for at in differing(page) if at in below]
    return stack, first(pages, min) + first(reversed(pages), max)


def _span(addresses):
    first, last = min(addresses), max(addresses)
    return '%Xh to %Xh' % (first, last + 1) if first < last else '%Xh' % first


def _other_writes(original, changed):
    names = [name for name in dict.fromkeys((*original.written, *changed.written))
             if original.written.get(name) != changed.written.get(name)]
    return ['something else is written to ' + _listed(names)] if names else []


def _other_codes(original, changed):
    if changed.codes == original.codes:
        return []
    at = next((i for i, (a, b) in enumerate(zip(original.codes, changed.codes)) if a != b),
              min(len(original.codes), len(changed.codes)))
    now, before = ('%Xh' % codes[at][1] if at < len(codes) else 'nothing more'
                   for codes in (changed.codes, original.codes))
    return ['port 80h shows %s instead of %s' % (now, before)]


def _other_modules(original, changed):
    before, after = collections.Counter(original.started), collections.Counter(changed.started)
    gone, new = before - after, after - before
    moved = [guid for guid, where in gone if any(guid == one and where != place for one, place in new)]
    found = ['%s starts in the %s, and not in the %s' % (name_of(changed, guid), after_it, before_it)
             for guid in moved[:MOST_NAMED] for (one, after_it) in new for (other, before_it) in gone
             if one == other == guid]
    counts = [collections.Counter(guid for guid, _ in run.started) for run in (changed, original)]
    more_or_less = [guid for guid in dict.fromkeys(guid for guid, _ in (*gone, *new))
                    if guid not in moved and all(count[guid] for count in counts)]
    for guid in more_or_less[:MOST_NAMED]:
        now, was = (count[guid] for count in counts)
        found.append('%s starts %d time%s instead of %d' % (name_of(changed, guid), now, '' if now == 1 else 's', was))
    for run, starts, one, more in ((original, gone, "%s doesn't start", "%d more modules don't start"),
                                   (changed, new, '%s starts, and did not before',
                                    '%d more modules start that did not before')):
        names = [name_of(run, start[0]) for start in dict.fromkeys(run.started)
                 if starts[start] and start[0] not in (*moved, *more_or_less)]
        found += [one % name for name in names[:MOST_NAMED]]
        if len(names) > MOST_NAMED:
            found.append(more % (len(names) - MOST_NAMED))
    if not found and original.started != changed.started:
        found.append('the modules start in another order')
    return found


def _traces(original, changed):
    """The sentences about what was not the same without another way of the whole run"""
    found = _changed_hobs(original, changed)
    for run, other, text in ((changed, original, 'code of %s runs that did not run before'),
                             (original, changed, 'code of %s does not run any more')):
        owners = dict.fromkeys(_place_of(run, address) for address in _only_in(run.code, other.code))
        if owners:
            found.append(text % _listed(list(owners)))
    if original.returned != changed.returned:
        now, before = dict(changed.returned), dict(original.returned)
        others = [guid for guid in now if guid in before and now[guid] != before[guid]]
        found += ['%s returns %Xh instead of %Xh' % (name_of(changed, guid), now[guid], before[guid])
                  for guid in others[:MOST_NAMED]] or ['the modules do not return the same']
    return found + _other_writes(original, changed)


def _only_in(first, second):
    """The addresses of the blocks of code in the first set that aren't in blocks of the second one, one after another.
    The engine doesn't always begin and end its blocks at the same places"""
    ran = []  # The blocks of the second set, with those that touch each other as one
    for address, size in sorted(second) if first != second else ():
        if ran and address <= ran[-1][1]:
            ran[-1][1] = max(ran[-1][1], address + size)
        else:
            ran.append([address, address + size])
    starts = [start for start, _ in ran]
    for address, size in sorted(first - second):
        at = bisect.bisect_right(starts, address) - 1
        if at < 0 or address + size > ran[at][1]:
            yield address


def _place_of(run, address):
    """Whose code is at an address, for people"""
    found = next((one.guid for one in run.places if one.start <= address < one.start + one.size), None)
    return name_of(run, found) if found else 'an unknown file at %Xh' % (address // PIECE * PIECE)


def _changed_hobs(original, changed):
    """The sentences about HOBs that only one of the runs left, or left with another content"""
    before, after = collections.Counter(original.hobs), collections.Counter(changed.hobs)
    names = dict.fromkeys(_name_of_hob(*hob) for hob in (*(before - after), *(after - before)))
    return ['another content of %s' % _listed(list(names))] if names else []


def _name_of_hob(kind, content):
    if kind == hobs.GUID_KIND and len(content) >= 16:
        return 'the HOB ' + guids.named(str(uuid.UUID(bytes_le=content[:16])).upper())
    return 'a HOB of the type %Xh' % kind
