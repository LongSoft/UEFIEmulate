# SPDX-License-Identifier: BSD-2-Clause
"""The command line: runs a module and prints what it did"""
import argparse
import json
import re
import sys
import uuid

from uefiemulator import pei, volumes

RETURNED, WRONG, ENDED_OTHERWISE = 0, 1, 2  # Exit codes
GUID = re.compile(r'[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}')
CODE_SECTIONS = (0x12, 0x10)  # TE and PE32

DESCRIPTION = '''Runs one PEI module on an emulated processor, and prints how it ended and what it did.
Exit code: 0 if it returned, 2 if it ended in another way, 1 for wrong arguments and files that can't be used.'''
EPILOG = '''All numbers but the seconds are hexadecimal: 1A0, 0x1A0 and 1A0h are the same. What nobody
describes is 0 or missing for the module, and the output says so.'''


class Unusable(Exception):
    """Something the user gave can't be used, and why"""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Unusable(message)


def number(text):
    digits = re.fullmatch(r'(?:0[xX])?([0-9A-Fa-f]+)[hH]?', text)
    if not digits:
        raise argparse.ArgumentTypeError('%r is no hexadecimal number' % text)
    return int(digits.group(1), 16)


def setting(text):
    """(number, value) of a register"""
    name, sign, value = text.partition('=')
    if not sign:
        raise argparse.ArgumentTypeError('%r is not of the form NUMBER=VALUE' % text)
    return number(name), number(value)


def stand_in(text):
    """(GUID, status) for a PPI"""
    name, sign, status = text.partition('=')
    if not GUID.fullmatch(name):
        raise argparse.ArgumentTypeError('%r is no GUID' % name)
    return name.upper(), number(status) if sign else 0


def seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0
    if not 0 < value < float('inf'):
        raise argparse.ArgumentTypeError('%r is no time' % text)
    return value


def parser():
    top = Parser(prog='uefiemulator', description='Runs single UEFI modules on an emulated processor.')
    kinds = top.add_subparsers(dest='kind', required=True, metavar='KIND', parser_class=Parser)
    one = kinds.add_parser('pei', help='run a PEI module', description=DESCRIPTION, epilog=EPILOG)
    one.add_argument('module', help='a PE32 or TE file, or the GUID of a file in the image')
    one.add_argument('--image', help='a firmware image, whose end is at 4 GB for the module')
    one.add_argument('--at', type=number, metavar='ADDRESS', help='where in memory the module is')
    one.add_argument('--boot-mode', type=number, default=0, metavar='N')
    for name, what in (('msr', 'an MSR'), ('port', 'an I/O port'), ('memory', 'a register at an address')):
        one.add_argument('--' + name, type=setting, action='append', default=[], metavar='N=VALUE',
                         help='the value of ' + what)
    one.add_argument('--stand-in', type=stand_in, action='append', default=[], metavar='GUID[=STATUS]',
                     help='give the module this PPI, with functions that only return the status')
    one.add_argument('--seconds', type=seconds, default=60, help='for each call of the module, 60 if not given')
    one.add_argument('--log', action='store_true', help='print on stderr what happens on the way')
    one.add_argument('--json', action='store_true', help='print the result as JSON')
    return top


def read(path):
    try:
        with open(path, 'rb') as f:
            return f.read()
    except OSError as error:
        raise Unusable('%s: %s' % (path, error.strerror)) from None


def module_in(image, guid):
    """The code of the first file with this GUID that has some"""
    found = [at for volume in volumes.volumes(image) for at, name, _ in volumes.files(image, volume) if name == guid]
    if not found:
        raise Unusable("%s isn't in the image, or only in packed data" % guid)
    contents = (volumes.section_content(image, at, kind) for at in found for kind in CODE_SECTIONS)
    content = next(filter(None, contents), None)
    if content is None:
        raise Unusable('%s has no module, or only in packed data' % guid)
    return content


def as_json(result):
    """The fields of the result, with names instead of places where they have several parts"""
    fields = result._asdict()
    fields['ending'] = result.ending._asdict()
    fields['notifications'] = [dict(ppi=guid, **ending._asdict()) for guid, ending in result.notifications]
    fields['hobs'] = [{'type': kind, 'content': content.hex()} for kind, content in result.hobs]
    return json.dumps(fields, indent=2)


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


def run(arguments):
    a = parser().parse_args(arguments)
    image = read(a.image) if a.image else b''
    if GUID.fullmatch(a.module):
        if not a.image:
            raise Unusable('a module can only be named by its GUID with --image')
        module = module_in(image, str(uuid.UUID(a.module)).upper())
    else:
        module = read(a.module)
    options = pei.Options(boot_mode=a.boot_mode, ports=dict(a.port), msrs=dict(a.msr), memory=dict(a.memory),
                          stand_ins=dict(a.stand_in), seconds=a.seconds, address=a.at)
    try:
        runner = pei.Pei(image, options, lambda line: print(line, file=sys.stderr) if a.log else None)
    except ValueError as error:
        raise Unusable(error) from None
    try:
        result = runner.run(module)
    except ValueError as error:
        raise Unusable('%s: %s' % (a.module, error)) from None
    finally:
        runner.close()
    print(as_json(result) if a.json else as_text(result))
    return RETURNED if result.ending.kind == 'returned' else ENDED_OTHERWISE


def main(arguments=None):
    try:
        return run(arguments)
    except Unusable as error:
        print('uefiemulator: %s' % error, file=sys.stderr)
        return WRONG


if __name__ == '__main__':
    sys.exit(main())
