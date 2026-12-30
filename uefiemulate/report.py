# SPDX-License-Identifier: BSD-2-Clause
"""What a module did, as text for people and as a stream of UTEF for programs"""
import hashlib

import uefiemulate
from uefiemulate import dxe, events, guids, pei, smm, statuses, utef
from uefiemulate.board import GIVEN_UP

RETURNED, WRONG, ENDED_OTHERWISE = 0, 1, 2  # Exit codes
NO_ANSWER = 3  # If no changed image is different, and one has no answer
WORDS = {RETURNED: 'done', ENDED_OTHERWISE: 'ended-otherwise', NO_ANSWER: 'ended-otherwise'}  # The same in UTEF
WRONG_ARGUMENTS, WRONG_FILE = 'wrong-arguments', 'wrong-file'  # The words for WRONG
MAIN = 1  # The number of the module that the user named
# What the lists of a result are, by the names of its fields
LISTS = {'notifications': 'notifications', 'statuses': 'status codes', 'installed': 'installed protocols',
         'found': 'protocols that were found', 'missing': 'protocols or PPIs that were not found',
         'variables': 'uses of variables', 'notifications_before': 'failed notifications of drivers before',
         'reads': 'places of the image that were read'}
MOST_READS, NEAR = 32, 0x40  # Places that were read and are listed, and how many bytes can be between two of one place
LEFT_BEFORE, MOST_BYTES = 'Left by a module before: ', 0x100  # And how much of such a HOB is shown
SERVICES = [(group, {one.name for one in services}) for group, services in (('boot', dxe.BOOT_SERVICES),
                                                                            ('runtime', dxe.RUNTIME_SERVICES))]
UNKNOWN = 'unknown, as no tree of the image says what the module needs'
LATER_BOOT_MODE = 0  # What the HOBs tell drivers that run after PEI


def exit_code(result):
    """The same rule for all phases: the entry of a module and all its notifications have to return without an error"""
    return _code_of([result.ending, *(ending for _, ending in result.notifications)], result.bits)


def _code_of(endings, bits):
    is_fine = all(one.kind == 'returned' and not statuses.is_error(one.value, bits) for one in endings)
    return RETURNED if is_fine else ENDED_OTHERWISE


def smi_code(called, bits):
    """The same rule for the handler and the notifications that came while it ran"""
    return _code_of([called.ending, *(ending for _, ending in called.notifications)], bits)


def smi_lines(called, which, bits, given):
    """What calling the handlers of an SMI gave, as text for people. `given` says whether there was a buffer"""
    name = 'guid %s' % which if isinstance(which, str) else 'software SMI %Xh' % which
    lines = ['Called: ' + name + (', in the driver ' + called.owner if called.owner else ''),
             'Handler: ' + text_of(called.ending, bits)]
    if given:
        lines.append('Buffer after the call: %s' % called.buffer.hex())
    for one in called.outside:
        if one.place == smm.BUFFER:
            where = 'the buffer'
        else:
            where = 'code at %Xh' % one.place if one.place is not None else 'unknown code'
        if one.service:
            group = next((' of the %s services' % name for name, services in SERVICES if one.service in services), '')
            text = 'calls %s%s, from %s' % (one.service, group, where)
        elif one.kind == 'run':
            text = 'runs code at %Xh, from %s' % (one.address, where)
        else:
            text = '%s %d bytes at %Xh, from %s' % (one.kind, one.size, one.address, where)
        lines.append('Outside: %s%s%s' % (text, ', %d times' % one.times if one.times > 1 else '', _by(one.owner)))

    def entries(form, field):
        return [form % one + _by(called.owners.get((field, one))) for one in getattr(called, field)]
    lines += ['Made up by the handler: %s, used %d times' % one for one in called.made_up.items()]
    lines += entries('Made up by the handler: protocol %s', 'stand_ins')
    if called.left_out:
        lines.append('Outside: %d more accesses are not listed' % called.left_out)
    if given and not called.read_buffer:
        lines.append('The handler never read the buffer')
    lines += ['Handler: ' + line for line in _notifications_text(called.notifications, bits, called.owners) +
              _codes_text(called.statuses, called.status_times, called.codes, called.codes_left, called.owners)]
    lines += entries('Handler: Installed: protocol %s', 'installed')
    lines += entries('Handler: Not found: protocol %s', 'missing')
    lines += ['Handler: ' + _variable_text(*one) + _by(called.owners.get(('variables', one)))
              for one in called.variables]
    lines += ['Handler: ' + line for line in _left_text(called.lists_left)]
    return [guids.named(line) for line in lines]


def _by(owner):
    """Behind what another driver than the module did in a call"""
    return ', by the driver ' + owner if owner else ''


def _variable_text(guid, name, what):
    return 'Variable: %s %s of %s' % (what, guids.shown(name), guid)


def _left_text(left):
    return ['Not listed: %d more %s' % (number, LISTS[name]) for name, number in left.items()]


def text_of(ending, bits):
    if ending.kind == 'returned':
        meaning = statuses.text_of(ending.value, bits)
        return 'returned %Xh' % ending.value + (' (%s)' % meaning if meaning else '')
    if not ending.address:
        return '%s: %s' % (ending.kind, ending.reason)
    return '%s at %Xh: %s' % (ending.kind, ending.address, ending.reason)


def as_text(result):
    lines = ['Ended: ' + text_of(result.ending, result.bits)]
    lines += _pei_text(result) if isinstance(result, pei.Result) else _dxe_text(result)
    lines += ['Made up: %s, used %d times' % one for one in result.made_up.items()]
    who = 'module' if isinstance(result, pei.Result) else 'driver'
    lines += ['Made up by a %s before: %s, used %d times' % (who, *one) for one in result.made_up_before.items()]
    lines += _reads_text(result) + _left_text(result.left_out)
    if result.ignored_writes:
        lines += ['Ignored: %d writes to flash' % result.ignored_writes]
    return '\n'.join(guids.named(line) for line in lines)


def _reads_text(result):
    """The largest places of the image that were read, in their order. Those of one reader that are near each other are
    one here"""
    found = {}
    for at, size, who in result.reads or ():
        places = found.setdefault(who, [])
        if places and at - places[-1][1] < NEAR:
            places[-1][1:] = at + size, places[-1][2] + size
        else:
            places.append([at, at + size, size])
    places = sorted(((*one, who) for who, all_of_it in found.items() for one in all_of_it), key=lambda one: -one[2])
    lines = ['Read: %Xh to %Xh of the image%s%s' % (
        start, end, ', %Xh bytes of it' % size if size < end - start else '', ', by ' + who if who else '')
        for start, end, size, who in sorted(places[:MOST_READS])]
    if places[MOST_READS:]:
        lines.append('Read: %d smaller places, %Xh bytes together'
                     % (len(places) - MOST_READS, sum(one[2] for one in places[MOST_READS:])))
    return lines or (['Read: nothing of the image'] if result.reads is not None else [])


def _codes_text(status_codes, times, ports, left, owners={}):
    lines = ['Status code: %Xh of the type %Xh%s%s' % (
        value, kind, ' (%d times)' % times[kind, value] if times.get((kind, value), 1) > 1 else '',
        _by(owners.get(('statuses', (kind, value))))) for kind, value in status_codes]
    lines += ['Port %Xh: %Xh' % one + _by(owners.get(('codes', one))) for one in ports]
    if left:
        lines.append('Port 80h: %d more codes are not listed' % left)
    return lines


def _notifications_text(notifications, bits, owners={}):
    """Notifications of events give no status, and those of SMM do"""
    return ['Notification for %s: %s%s' % (
        name, 'returned' if ending[:2] == ('returned', 0) else text_of(ending, bits),
        _by(owners.get(('notifications', (name, ending))))) for name, ending in notifications]


def _services_text(result, what):
    return ['Used: service %s, %d times' % one for one in result.services.items()] + \
           ['Not found: %s %s' % (what, guid) for guid in result.missing] + \
           ['Made up: %s %s' % (what, guid) for guid in result.stand_ins] + \
           ['Made up by a %s before: %s %s' % ('module' if what == 'PPI' else 'driver', what, guid)
             for guid in result.stand_ins_before]


def _pei_text(result):
    lines = ['Notification for %s: %s' % (guid, text_of(ending, result.bits)) for guid, ending in result.notifications]
    names = _titles(result)
    lines += _before_text(result, names, 'module')
    lines += _codes_text(result.statuses, result.status_times, result.ports, result.codes_left)
    lines += ['Boot mode: %Xh' % result.boot_mode]
    lines += ['Installed: PPI ' + guid for guid in result.ppis]
    lines += ['Left: HOB of the type %Xh with %s' % (kind, content.hex() or 'nothing') for kind, content in result.hobs]
    lines += hobs_before_text(result, MOST_BYTES)
    return lines + _services_text(result, 'PPI')


def hobs_before_text(result, most=None):
    """The HOBs of modules before, with so many bytes of each. That with the PCDs can be long"""
    names, lines = _titles(result), []
    for kind, content, guid in getattr(result, 'hobs_before', ()):
        shown, more = content[:most].hex() or 'nothing', len(content) - len(content[:most])
        lines.append(LEFT_BEFORE + '%s, HOB of the type %Xh with %s' % (names.get(guid, guid), kind, shown)
                     + (' and %Xh more bytes' % more if more else ''))
    return lines


def _titles(result):
    """{GUID: how it is shown} of those that ran before the module"""
    return {driver.guid: '%s (%s)' % (driver.guid, driver.name) if driver.name else driver.guid
            for driver in result.drivers}


def _before_text(result, names, what):
    lines = ['Notification of a %s before: %s, for %s: %s' % (what, names.get(guid, guid), cause,
                                                               text_of(ending, result.bits))
             for cause, ending, guid in result.notifications_before]
    return lines + ['Ran before: %s%s: %s' % (names[driver.guid], ' for the protocol ' + driver.wanted_for
                                              if driver.wanted_for else '', text_of(driver.ending, result.bits))
                    for driver in result.drivers]


def _dxe_text(result):
    names = _titles(result)
    lines = _notifications_text(result.notifications, result.bits) + _before_text(result, names, 'driver')
    if result.unmet is None:
        lines += ['Depends on: ' + (result.unmet_because or UNKNOWN)]
    lines += ['Depends on: protocol %s, which nobody installs' % guid for guid in result.unmet or []]
    lines += ['Depends on: ' + result.unmet_because] if result.unmet_because and result.unmet is not None else []
    lines += _codes_text(result.statuses, result.status_times, result.ports, result.codes_left)
    lines += ['Installed: protocol ' + guid for guid in result.installed]
    lines += ['Found: protocol %s of %s' % (guid, names.get(provider, provider) or 'the emulator')
              for guid, provider in result.found]
    lines += ['Called: function %d of the protocol %s, %d times' % (number, guid, times)
              for (guid, number), times in result.calls.items()]
    lines += [_variable_text(*one) for one in result.variables]
    lines += ['Handler: %s, at %Xh' % (_handler_name(one), one.function) for one in _handlers(result)]
    lines += ['Waits for: ' + name for name in result.waits_for]
    return lines + _services_text(result, 'protocol')


def _handlers(result):
    """Those for SMIs, which only SMM drivers have"""
    return getattr(result, 'handlers', ())


def _handler_name(handler):
    if handler.name is None:
        return handler.kind
    return '%s %s' % (handler.kind, handler.name if handler.kind == 'guid' else '%Xh' % handler.name)


def described(content):
    """What a stream says about a file"""
    return {'sha256': hashlib.sha256(content).hexdigest(), 'size': len(content)}


def _hex(value):
    return '%#x' % value


def call_line(what, ending, bits, module=MAIN, **more):
    kind = 'limit' if ending.kind == GIVEN_UP else ending.kind  # The format has one word for all limits
    line = {'kind': 'call', 'module': module, 'what': what, 'ending': kind, **more}
    if ending.kind == 'returned':
        name = statuses.name_of(ending.value, bits)
        return dict(line, status=_hex(ending.value), **({'status_name': name} if name else {}))
    return dict(line, address=_hex(ending.address), reason=ending.reason or ending.kind)


def message(code, text, level='info', **more):
    return {'kind': 'message', 'level': level, 'code': code, 'text': text, **more}


def _notification(cause, ending, bits, module=MAIN):
    """A call. One that has no GUID, as an event was signaled or a timer ended, has no place there, and is a message"""
    guid = _guid_of(cause)
    if guid:
        return call_line('notification', ending, bits, module, guid=guid)
    is_fine = ending.kind == 'returned' and not statuses.is_error(ending.value, bits)
    return message('notification-without-guid', 'Notification for %s: %s' % (cause, text_of(ending, bits)),
                    'info' if is_fine else 'warning', module=module)


def _interfaces(change, guids, **more):
    return [{'kind': 'interface', 'guid': guid, 'change': change, **more} for guid in guids]


def _pei_lines(result, module):
    lines = [module, *_before_lines(result), call_line('entry', result.ending, result.bits)]
    lines += [call_line('notification', ending, result.bits, guid=guid) for guid, ending in result.notifications]
    lines += _late_lines(result)
    return lines + _interfaces('installed', result.ppis, module=MAIN)


def _numbers(result):
    """{GUID: number} of the drivers before the module"""
    numbers = {}
    for number, driver in enumerate(result.drivers, MAIN + 1):
        numbers.setdefault(driver.guid, number)
    return numbers


def _before_lines(result):
    """Those that ran before the module"""
    lines = []
    for number, driver in enumerate(result.drivers, MAIN + 1):
        line = {'kind': 'module', 'id': number, 'role': 'needed', 'item': driver.reference, 'text': driver.name,
                'wanted_for': driver.wanted_for}
        lines += [{name: value for name, value in line.items() if value},
                  call_line('entry', driver.ending, result.bits, number)]
    return lines


def _late_lines(result):
    """Their notifications that failed, each under the number of its driver, if that is listed"""
    numbers = _numbers(result)
    return [_notification(cause, ending, result.bits, numbers[owner])
            for cause, ending, owner in result.notifications_before if numbers.get(owner)]


def _dxe_lines(result, module):
    lines, numbers = [module, *_before_lines(result)], _numbers(result)
    lines += [call_line('entry', result.ending, result.bits)]
    lines += [_notification(cause, ending, result.bits) for cause, ending in result.notifications]
    lines += _late_lines(result)
    lines += _interfaces('unmet', result.unmet or [], module=MAIN)
    if result.unmet is None:
        lines.append(message('dependencies-unknown', 'Depends on: ' + (result.unmet_because or UNKNOWN), module=MAIN))
    elif result.unmet_because:
        lines.append(message('never-starts', 'Depends on: ' + result.unmet_because, 'warning', module=MAIN))
    lines += _interfaces('installed', result.installed, module=MAIN)
    for guid, provider in result.found:
        lines += _interfaces('found', [guid], module=MAIN, **_provided_by(numbers.get(provider)))
    providers = {guid: provider for guid, provider in reversed(result.found)}
    for (guid, function), times in result.calls.items():
        lines += _interfaces('called', [guid], module=MAIN, **_provided_by(numbers.get(providers.get(guid))),
                             function=function, times=times)
    lines += _interfaces('waited-for', filter(None, map(_guid_of, result.waits_for)), module=MAIN)
    if events.A_TIMER in result.waits_for:
        lines.append(message('timer-pending', 'A notification for a timer never came, as no time passes'))
    lines += [_variable(*one) for one in result.variables]
    return lines + [{'kind': 'handler', 'module': MAIN, 'how': one.kind, **_handler_number(one),
                     'function': _hex(one.function)} for one in _handlers(result)]


def _variable(guid, name, change, module=MAIN):
    if not name:
        return message('variable-without-name', 'Variable: %s one with no name of %s' % (change, guid), module=module)
    if any('\ud800' <= letter <= '\udfff' for letter in name):  # Half of a pair is no text
        return message('variable-without-text', _variable_text(guid, name, change), module=module)
    return {'kind': 'variable', 'module': module, 'guid': guid, 'name': name, 'change': change}


def _handler_number(handler):
    if handler.kind == 'guid':
        return {'guid': handler.name}
    has_room = handler.name is not None and handler.name <= utef.LARGEST
    return {'number': handler.name} if has_room else {}


def _provided_by(number):
    return {'provider': number} if number else {}


def _guid_of(name):
    """The GUID behind the name of a protocol or a group of events, or None for other causes"""
    if events.GUID.fullmatch(name):
        return name
    return next((guid for guid, group in events.NAMES.items() if group == name), None)


def start_line(image):
    return {'kind': 'start', 'format': utef.FORMAT, 'version': utef.VERSION, 'content': 'run',
            'program': 'UEFIEmulate', 'program_version': uefiemulate.__version__, 'image': image}


def code_lines(status_codes, times, ports, left, module_of=lambda _field, _entry: MAIN):
    def shown(field, entry):
        number = module_of(field, entry)
        return {'x-module': number} if number != MAIN else {}
    lines = [{'kind': 'code', 'code_type': _hex(kind), 'value': _hex(value),
              **({'x-times': times[kind, value]} if times.get((kind, value), 1) > 1 else {}),
              **shown('statuses', (kind, value))} for kind, value in status_codes]
    lines += [{'kind': 'code', 'port': _hex(port), 'value': _hex(value), **shown('codes', (port, value))}
              for port, value in ports]
    if left:
        lines.append(message(utef.LEFT_OUT, 'Port 80h: %d more codes are not listed' % left, 'warning'))
    return lines


def _access(one, span, numbers):
    is_in_buffer = span[0] <= one.address < span[1]
    line = {'kind': 'access', 'module': numbers.get(one.owner, MAIN), 'how': one.kind,
            'where': 'buffer' if is_in_buffer else 'outside', 'address': _hex(one.address), 'size': one.size,
            'from': _hex(one.code or 0), 'times': one.times}
    if one.service:
        line['x-service'] = one.service
    if one.place == smm.BUFFER and not is_in_buffer:
        line['x-through-buffer'] = True
    return line


def _smi_lines(called, which, given, result):
    """A call of handlers. A line of a kind that the entry has too gets a mark"""
    numbers, bits = _numbers(result), result.bits
    name = {'guid': which} if isinstance(which, str) else {'number': which}
    lines = [call_line('handler', called.ending, bits, numbers.get(called.owner, MAIN), **name)]
    lines += [_access(one, called.span, numbers) for one in called.outside]
    if called.left_out:
        lines.append(message(utef.LEFT_OUT, '%d more accesses of the handler are not listed' % called.left_out,
                              'warning'))
    if given and not called.read_buffer:
        lines.append(message('buffer-not-read', 'The handler never read the buffer'))

    def module_of(field, entry):
        return numbers.get(called.owners.get((field, entry)), MAIN)
    more = [_notification(*one, bits, module_of('notifications', one)) for one in called.notifications]
    for change, field in (('installed', 'installed'), ('missing', 'missing'), ('stand-in', 'stand_ins')):
        for guid in getattr(called, field):
            more += _interfaces(change, [guid], module=module_of(field, guid))
    more += [_variable(*one, module_of('variables', one)) for one in called.variables]
    more += code_lines(called.statuses, called.status_times, called.codes, called.codes_left, module_of)
    more += [{'kind': 'made-up', 'text': name, 'times': times} for name, times in called.made_up.items()]
    more += [message(utef.LEFT_OUT, text, 'warning') for text in _left_text(called.lists_left)]
    return lines + [{**line, 'x-handler': True} for line in more]


def as_stream(result, exit_code, module, image, problems, call=None, not_called='', said=()):
    """`module` is what its line says next to its number, `image` is the content of one, or empty. `call` is None or
    (an Smi, the GUID or the number that it was for, whether there was a buffer), and `not_called` says why not. `said`
    has the messages about the whole image. They come first, as the end of a stream that is too long is cut off"""
    is_pei, numbers = isinstance(result, pei.Result), _numbers(result)
    lines = (_pei_lines if is_pei else _dxe_lines)(result, {'kind': 'module', 'id': MAIN, 'role': 'main', **module})
    lines += _interfaces('missing', result.missing, module=MAIN) + _interfaces('stand-in', result.stand_ins)
    lines += _interfaces('stand-in', result.stand_ins_before, **{'x-before': True})
    lines += [message(utef.LEFT_OUT, text, 'warning') for text in _left_text(result.left_out)]
    lines += code_lines(result.statuses, result.status_times, result.ports, result.codes_left)
    if is_pei:
        lines += [{'kind': 'hob', 'number': kind, 'bytes': content.hex()} for kind, content in result.hobs]
        lines += [{'kind': 'hob', 'number': kind, 'bytes': content.hex(), 'module': numbers[guid]}
                  for kind, content, guid in result.hobs_before if numbers.get(guid)]
    lines += [{'kind': 'service', 'module': MAIN, 'name': name, 'times': n} for name, n in result.services.items()]
    lines += [{'kind': 'made-up', 'text': name, 'times': times} for name, times in result.made_up.items()]
    lines += [{'kind': 'made-up', 'text': name, 'times': times, 'x-before': True}
              for name, times in result.made_up_before.items()]
    lines += _smi_lines(*call, result) if call else []
    if not_called:
        lines.append(message('not-called', 'Not called: ' + not_called, 'warning', module=MAIN))
    lines += [{'kind': 'state', 'boot_mode': _hex(result.boot_mode if is_pei else LATER_BOOT_MODE),
               'ignored_writes': result.ignored_writes, **({'buffer': call[0].buffer.hex()} if call else {}),
               **({} if result.reads is None else {'x-read': [
                   {'at': at, 'size': size, **({'guid': who} if who else {})} for at, size, who in result.reads]})}]
    lines += [message('image-problem', text, 'warning') for text in problems]
    return stream_of(image, [*said, *lines], exit_code)


def stream_of(image, lines, exit_code):
    return utef.write(start_line(described(image) if image else None), lines,
                      {'kind': 'end', 'exit': WORDS[exit_code], 'exit_code': exit_code})


def problem_stream(text, word):
    """What a program gets if nothing ran, with the word for the reason"""
    return utef.write(start_line(None), [{'kind': 'problem', 'text': text}],
                      {'kind': 'end', 'exit': word, 'exit_code': WRONG})
