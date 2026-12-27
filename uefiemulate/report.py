# SPDX-License-Identifier: BSD-2-Clause
"""What a module did, as text for people and as a stream of UTEF for programs"""
import hashlib

import uefiemulate
from uefiemulate import utef

RETURNED, WRONG, ENDED_OTHERWISE = 0, 1, 2  # Exit codes
WORDS = {RETURNED: 'done', ENDED_OTHERWISE: 'ended-otherwise'}  # The same in UTEF
MAIN = 1  # The number of the module that the user named


def text_of(ending):
    if ending.kind == 'returned':
        return 'returned %Xh' % ending.value
    return '%s at %Xh: %s' % (ending.kind, ending.address, ending.reason)


def as_text(result):
    lines = ['Ended: ' + text_of(result.ending)]
    lines += ['Notification for %s: %s' % (guid, text_of(ending)) for guid, ending in result.notifications]
    lines += ['Status code: %Xh of the type %Xh' % (value, kind) for kind, value in result.statuses]
    lines += ['Port %Xh: %Xh' % one for one in result.ports]
    lines += ['Boot mode: %Xh' % result.boot_mode]
    lines += ['Installed: PPI ' + guid for guid in result.ppis]
    lines += ['Left: HOB of the type %Xh with %s' % (kind, content.hex() or 'nothing') for kind, content in result.hobs]
    lines += ['Used: service %s, %d times' % one for one in result.services.items()]
    lines += ['Not found: PPI ' + guid for guid in result.missing]
    lines += ['Made up: PPI ' + guid for guid in result.stand_ins]
    lines += ['Made up: %s, used %d times' % one for one in result.made_up.items()]
    if result.ignored_writes:
        lines += ['Ignored: %d writes to flash' % result.ignored_writes]
    return '\n'.join(lines)


def described(content):
    """What a stream says about a file"""
    return {'sha256': hashlib.sha256(content).hexdigest(), 'size': len(content)}


def _hex(value):
    return '%#x' % value


def _call(what, ending, **more):
    line = {'kind': 'call', 'module': MAIN, 'what': what, 'ending': ending.kind, **more}
    if ending.kind == 'returned':
        return dict(line, status=_hex(ending.value))
    return dict(line, address=_hex(ending.address), reason=ending.reason)


def _interfaces(change, guids, **more):
    return [{'kind': 'interface', 'guid': guid, 'change': change, **more} for guid in guids]


def as_stream(result, exit_code, module, image, problems):
    """`module` is what its line says next to its number, `image` is described(), or None without one"""
    start = {'kind': 'start', 'format': utef.FORMAT, 'version': utef.VERSION, 'content': 'run',
             'program': 'UEFIEmulate', 'program_version': uefiemulate.__version__, 'image': image}
    lines = [{'kind': 'module', 'id': MAIN, 'role': 'main', **module}, _call('entry', result.ending)]
    lines += [_call('notification', ending, guid=guid) for guid, ending in result.notifications]
    lines += _interfaces('installed', result.ppis, module=MAIN) + _interfaces('missing', result.missing, module=MAIN)
    lines += _interfaces('stand-in', result.stand_ins)
    lines += [{'kind': 'code', 'type': _hex(kind), 'value': _hex(value)} for kind, value in result.statuses]
    lines += [{'kind': 'code', 'port': _hex(port), 'value': _hex(value)} for port, value in result.ports]
    lines += [{'kind': 'hob', 'type': kind, 'bytes': content.hex()} for kind, content in result.hobs]
    lines += [{'kind': 'service', 'module': MAIN, 'name': name, 'times': n} for name, n in result.services.items()]
    lines += [{'kind': 'made-up', 'text': name, 'times': times} for name, times in result.made_up.items()]
    lines += [{'kind': 'state', 'boot_mode': _hex(result.boot_mode), 'ignored_writes': result.ignored_writes}]
    lines += [{'kind': 'message', 'level': 'warning', 'code': 'image-problem', 'text': text} for text in problems]
    return utef.write(start, lines, {'kind': 'end', 'exit': WORDS[exit_code], 'exit_code': exit_code})
