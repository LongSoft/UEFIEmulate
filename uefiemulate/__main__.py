# SPDX-License-Identifier: BSD-2-Clause
"""The command line: runs a module and prints what it did"""
import argparse
import collections
import contextlib
import dataclasses
import itertools
import os
import re
import shutil
import signal
import sys
import threading
import time
import uuid

import unicorn

import uefiemulate
from uefiemulate import (compare, core, core_stream, dxe, events, guids, loader, pei, phase, report, smm, tree,
                         utef_lines, volumes)
from uefiemulate.machine import AllOver
from uefiemulate.report import WRONG

GUID = re.compile(r'[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}')
PROGRAM, PROGRAM_VARIABLE = ('UEFIExtract', 'uefiextract'), 'UEFIEXTRACT'
HOB = re.compile(r'(%s)=((?:[0-9A-Fa-f]{2})*)' % GUID.pattern.replace('(', '(?:'))
VARIABLE = re.compile(r'(%s):(.+)=((?:[0-9A-Fa-f]{2})*)' % GUID.pattern.replace('(', '(?:'), re.DOTALL)
KEPT_VARIABLE = 7  # The attributes of one that stays, and that also the system can read
MOST_PROBLEMS = 5  # That are printed without --log
MOST_SECONDS = 24 * 60 * 60
MOST_COMPARED = 10  # Files with other code under the same GUID. Each can take 128 MB of memory
# For all runs of an image if the user has no limit for them, and so many times --seconds if that is more
TOTAL_SECONDS, TOTAL_CALLS = 60 * 60, 10
TOO_LATE = compare.Answer(compare.NO_ANSWER, ['the time for all runs was over, and --total-seconds gives them more'],
                          [])
NOTHING_CHANGED = '--control needs a changed image, with --changed or --flip'
CORE_SECONDS = 300  # For a run of a PEI core, if the user wants no other time. Some hash the whole flash more than once
NO_ANSWER = 3  # The exit code of pei-core if no image is different, and one has no answer
INTERRUPTED = 130  # The exit code after Ctrl-C, as a shell has it

# What the user named, with what is around it. line is what a stream says about the module, and problems are sentences
# about data of the image that nobody could read. files is the Tree, or None if nobody needs it
Found = collections.namedtuple('Found', 'module image line problems files guid doubt', defaults=(None, '', ''))

DESCRIPTION = '''Runs one %s on an emulated processor, and prints how it ended and what it did.
Exit code: 0 if it and all its notifications returned without an error, 2 if not, and 1 for wrong arguments and files
that can't be used.'''
EPILOG = '''All numbers but the seconds are hexadecimal: 1A0, 0x1A0 and 1A0h are the same. What nobody
describes is 0 or missing for the module, and the output says so.'''


CORE_DESCRIPTION = '''Runs the PEI core of an image, which starts the modules of the image by itself. Modules that wait
for hardware are left out, and a stand-in takes the place of the one that makes the memory work. Changed images run in
the same way as the original, and the answer for each is one of these: same, different, or no answer.
Exit code: 2 if an image is different, 3 if none is and one has no answer, 0 if all are the same, and 1 for wrong
arguments and files that can't be used. Without a changed image, 0 if the core got its memory, and 3 if not.'''


class Unusable(Exception):
    """Something the user gave can't be used, and why. `word` is what UTEF calls the reason"""
    def __init__(self, reason, word=report.WRONG_ARGUMENTS):
        super().__init__(reason)
        self.word = word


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


def processor_setting(text):
    """(function, values) of CPUID"""
    function, sign, values = text.partition('=')
    if not sign:
        raise argparse.ArgumentTypeError('%r is not of the form FUNCTION=EAX,EBX,ECX,EDX' % text)
    return number(function), tuple(number(value) for value in values.split(','))


def stand_in(text):
    """(GUID, status) for a PPI, or RESET as the status"""
    name, sign, status = text.partition('=')
    if not GUID.fullmatch(name):
        raise argparse.ArgumentTypeError('%r is no GUID' % name)
    if status.lower() == phase.RESET:
        return name.upper(), phase.RESET
    return name.upper(), number(status) if sign else 0


def guid(text):
    if not GUID.fullmatch(text):
        raise argparse.ArgumentTypeError('%r is no GUID' % text)
    return text.upper()


def variable(text):
    """((GUID, name), (attributes, bytes)) of a variable"""
    found = VARIABLE.fullmatch(text)
    if not found:
        raise argparse.ArgumentTypeError('%r is not of the form GUID:NAME=HEX' % text)
    return (found.group(1).upper(), found.group(2)), (KEPT_VARIABLE, bytes.fromhex(found.group(3)))


def hob(text):
    """(GUID, bytes) of a HOB"""
    found = HOB.fullmatch(text)
    if not found:
        raise argparse.ArgumentTypeError('%r is not of the form GUID=HEX' % text)
    return found.group(1).upper(), bytes.fromhex(found.group(2))


def which_handler(text):
    """The GUID of handlers, or the number of a software SMI"""
    return guid(text) if GUID.fullmatch(text) else number(text)


def register_setting(text):
    """(NAME, value) of a register that the processor saved, where the value is a number or the buffer"""
    name, sign, value = text.partition('=')
    if not sign or name.upper() not in smm.REGISTER_NUMBERS:
        raise argparse.ArgumentTypeError('%r is not of the form NAME=VALUE, with a register such as RBX' % text)
    return name.upper(), (smm.BUFFER if value.lower() == smm.BUFFER else number(value))


@contextlib.contextmanager
def ended_by_interrupt():
    """While a module runs, Ctrl-C ends the program as if it were none of Python's, as Python hears of it only when the
    engine comes back. A shell gives 130 as the exit code then"""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    before = signal.signal(signal.SIGINT, signal.SIG_DFL)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, before)


def seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0
    if not 0 < value <= MOST_SECONDS:
        raise argparse.ArgumentTypeError('%r is no time' % text)
    return value


def parser():
    top = Parser(prog='uefiemulate', description='Runs single UEFI modules on an emulated processor.')
    top.add_argument('--version', action='version', version='UEFIEmulate %s with Unicorn %s' % (
        uefiemulate.__version__, unicorn.__version__))
    kinds = top.add_subparsers(dest='kind', required=True, metavar='KIND', parser_class=Parser)
    one = kinds.add_parser('pei', help='run a PEI module', description=DESCRIPTION % 'PEI module', epilog=EPILOG)
    add_options(one, 'PPI')
    add_image_options(one)
    one.add_argument('--boot-mode', type=number, default=0, metavar='N')
    one.add_argument('--first', type=guid, action='append', default=[], metavar='GUID',
                     help='a module of the image that runs before this one, as in the order of a board')
    one.add_argument('--volume-hobs', action='store_true', help='with a HOB for each volume of the image, as a core '
                     'leaves them')
    one.add_argument('--hardware', action='store_true', help='with the timers, serial ports and clock that '
                     'DXE drivers have')
    one.add_argument('--installed-only', action='store_true', help='run no notification whose PPI nobody installs, '
                     'instead of giving it a stand-in')
    for kind, name, more in (('dxe', 'DXE driver', ''), ('smm', 'SMM driver', '''
The handlers that it registers are listed. None of them is called unless --smi asks for one.''')):
        one = kinds.add_parser(kind, help='run a %s' % name, epilog=EPILOG, description=DESCRIPTION % (
            name + ', and before it those of the image that it depends on,') + more)
        add_driver_options(one)
        if kind == 'smm':
            add_call_options(one)
        else:
            add_image_options(one)
    one = kinds.add_parser('pei-core', help='run the PEI core of an image, and compare changed images',
                           description=CORE_DESCRIPTION, epilog=EPILOG)
    add_core_options(one)
    return top


def add_core_options(one):
    one.add_argument('original', help='a firmware image, whose end is at 4 GB for the processor')
    one.add_argument('--changed', action='append', default=[], metavar='IMAGE', help='a changed copy of the image')
    add_flip(one)
    one.add_argument('--leave-out', type=guid, action='append', default=[], metavar='GUID',
                     help='a module that only returns 0. Others are still looked for')
    one.add_argument('--memory-at', type=guid, metavar='GUID',
                     help='the module whose place the stand-in for the memory training takes')
    add_registers(one)
    one.add_argument('--seconds', type=seconds, default=CORE_SECONDS, help='for each run, %d if not given'
                     % CORE_SECONDS)
    add_total(one, 'all runs together')
    one.add_argument('--log', action='store_true', help='print on stderr what happens on the way')
    one.add_argument('--utef', action='store_true', help='print a stream in the format UTEF for each image, for '
                     'programs')


def add_flip(one):
    one.add_argument('--flip', type=number, action='append', default=[], metavar='PLACE',
                     help='the same as --changed, with a copy whose byte at this place has all bits the other way')
    one.add_argument('--control', action='store_true', help='if a changed image takes no other way, damage it at each '
                     'changed place, one after another. It only stays the same if each of these is noticed')


def add_image_options(one):
    """What the module does with the image"""
    one.add_argument('--reads', action='store_true', help='list what is read of the image')
    one.add_argument('--changed', action='append', default=[], metavar='IMAGE', help='run the same with this changed '
                     'copy of the image, and say whether that is the same or different')
    add_flip(one)


def add_total(one, what):
    one.add_argument('--total-seconds', type=seconds, metavar='SECONDS', help='for %s. If not given, it is an hour '
                     'for each image, or %d times --seconds if that is more' % (what, TOTAL_CALLS))


def add_registers(one):
    for name, what in (('msr', 'an MSR'), ('port', 'an I/O port'), ('memory', 'a register at an address')):
        one.add_argument('--' + name, type=setting, action='append', default=[], metavar='N=VALUE',
                         help='the value of ' + what)
    one.add_argument('--cpuid', type=processor_setting, action='append', default=[], metavar='N=EAX,EBX,ECX,EDX',
                     help='what this function of CPUID gives; the last registers can be left out')


def add_call_options(one):
    """What calls the handlers that an SMM driver registered, once it ran"""
    one.add_argument('--smi', type=which_handler, metavar='NUMBER|GUID', help='call the handlers of this software SMI, '
                     'by its number, or the handlers of this GUID, after the module ran')
    one.add_argument('--buffer', metavar='FILE', help='the buffer that the handlers get, from this file, which lies '
                     'outside of SMRAM')
    one.add_argument('--register', type=register_setting, action='append', default=[], metavar='NAME=VALUE',
                     help='a register that the processor saved, such as RBX; the value buffer is the address of the '
                     'buffer')


def add_driver_options(one):
    add_options(one, 'protocol')
    one.add_argument('--alone', action='store_true', help='without the drivers that it depends on')
    one.add_argument('--first', type=guid, action='append', default=[], metavar='GUID',
                     help='a driver of the image that runs before all others')
    one.add_argument('--event', action='append', default=[], metavar='NAME', help='what happens after the entry: '
                     '%s, or the GUID of another group of events' % ', '.join(events.MOMENTS))
    one.add_argument('--variable', type=variable, action='append', default=[], metavar='GUID:NAME=HEX',
                     help='a UEFI variable that is there')
    one.add_argument('--hob', type=hob, action='append', default=[], metavar='GUID=HEX',
                     help='a HOB, by which PEI told the driver something')
    one.add_argument('--late-volumes', action='store_true', help='leave the volumes of the image out of the HOBs, for '
                     'a driver that only looks at volumes found after PEI')


def add_options(one, interface):
    """What all kinds of modules have"""
    one.add_argument('module', help='a PE32 or TE file, or the GUID of a file in the image')
    one.add_argument('--image', help='a firmware image, whose end is at 4 GB for the module')
    one.add_argument('--at', type=number, metavar='ADDRESS', help='where in memory the module is')
    add_registers(one)
    one.add_argument('--stand-in', type=stand_in, action='append', default=[], metavar='GUID[=STATUS]',
                     help='give the module this %s, with' % interface +
                     ' functions that only return the status')
    one.add_argument('--seconds', type=seconds, default=60, help='for each call of the module, 60 if not given')
    add_total(one, 'the whole run, with all drivers that the module depends on')
    one.add_argument('--log', action='store_true', help='print on stderr what happens on the way')
    one.add_argument('--utef', action='store_true', help='print the result in the format UTEF, for programs')
    one.add_argument('--uefiextract', metavar='PROGRAM', help='the program UEFIExtract, which finds modules in packed '
                     'data. If not given, the variable UEFIEXTRACT or the path of programs says where it is')
    one.add_argument('--tree', metavar='FILE', help='what UEFIExtract wrote about the image, instead of running it')
    one.add_argument('--tree-data', metavar='FILE', help='the data file that belongs to it')


def read(path, most=-1):
    try:
        with open(path, 'rb') as f:
            return f.read(most)
    except OSError as error:
        raise Unusable('%s: %s' % (path, error.strerror), report.WRONG_FILE) from None


def unpacked_modules(image, guid):
    """(code, item) of each file with this GUID that has some, without a look into packed data"""
    for volume in volumes.volumes(image):
        system = volumes.file_system(image, volume)
        for at, name, _ in volumes.files(image, volume):
            content = volumes.code(image, at, system) if name == guid else None
            if content:
                start, size = volumes.content(image, at, system)
                yield content, {'place': [{'at': at, 'size': start + size - at}], 'type': 'file', 'guid': guid}


def doubt_about(guid, item, code, others):
    """A sentence if one of the other codes isn't the same, as the GUID doesn't say which module the user means then"""
    others = {other for other in others if other != code}
    known = loader.without_address(code) if 0 < len(others) <= MOST_COMPARED else None
    if len(others) <= MOST_COMPARED and all(loader.without_address(other) == known for other in others):
        return ''
    what = 'not with the same code' if len(others) <= MOST_COMPARED else 'with too many different ones to compare'
    place = ', in what is packed at '.join('%Xh' % one['at'] for one in reversed(item['place']))
    return '%s is in more than one file, and %s. The one at %s runs' % (guid, what, place)


def tree_of(image, a, wanted):
    """The tree of an image, from files if the user gave some, or from UEFIExtract. `wanted` is the module that it is
    needed for"""
    if a.tree:
        if not a.tree_data:
            raise Unusable('--tree needs the data file too, with --tree-data')
        found = tree.read(read(a.tree, utef_lines.MOST_STREAM_BYTES + 1), a.tree_data)
        if image:
            known = report.described(image)  # Only these fields are compared: a reader skips the others
            if {key: (found.image or {}).get(key) for key in known} != known:
                raise Unusable('%s is about another image' % a.tree)
        return found
    program = a.uefiextract or os.environ.get(PROGRAM_VARIABLE) or next(filter(None, map(shutil.which, PROGRAM)), None)
    if not program and needs_drivers(a):
        raise Unusable('UEFIExtract finds the drivers that the module depends on: say where it is with --uefiextract, '
                       'or leave them out with --alone')
    if not program:
        raise Unusable("%s isn't in the image without unpacking. UEFIExtract can unpack it: say where it is with "
                       '--uefiextract' % wanted)
    return tree.extract(image, program)


def needs_drivers(a):
    return a.kind != 'pei' and (not a.alone or a.first)


def copy_of(path, original):
    """The content of a changed copy of an image"""
    content = read(path)
    if len(content) != len(original):
        raise Unusable('%s has another size than the original, %Xh bytes instead of %Xh'
                       % (path, len(content), len(original)), report.WRONG_FILE)
    return content


def controlled(a, original, content, where, ask):
    """The Answer that `ask` gives for a changed image, after a control if the user wants one"""
    answer = ask(content, where)
    if a.control and (answer.word == compare.SAME or answer.differs and answer.word == compare.NO_ANSWER):
        return compare.with_control(answer, original, content, where, ask)
    return answer


def flipped(original, path, places):
    """(name, content) of a copy for each place, made only when it is asked for, as an image can be large"""
    for place in places:
        if place >= len(original):
            raise Unusable('%s has no byte at %Xh' % (path, place))
    return (('Byte %Xh flipped' % place, original[:place] + bytes([original[place] ^ 0xFF]) + original[place + 1:])
            for place in places)


def packed(image, a):
    """The first PEI module that has to run before this one and that isn't in the image without unpacking, or None"""
    return next((one for one in a.first if not any(unpacked_modules(image, one))), None) if a.kind == 'pei' else None


def named(a):
    """What the user named as the module"""
    image = a.content or (read(a.image) if a.image else b'')
    is_guid, has_image = GUID.fullmatch(a.module), a.image or a.tree
    if not has_image and (is_guid or a.first):
        raise Unusable('a module can only be named by its GUID with --image')
    other = packed(image, a) if a.image else None
    if not is_guid and not a.tree and not (a.image and needs_drivers(a)) and not other:
        return Found(read(a.module), image, {}, [])
    if not is_guid:  # The tree is read even when the drivers are left out, as it says what the module needs
        module, files = read(a.module), tree_of(image, a, other)
        show(files.problems, a.log)
        return Found(module, image or image_of(files), {}, files.problems, files)
    guid = str(uuid.UUID(a.module)).upper()
    found = [] if a.tree or needs_drivers(a) or other else list(unpacked_modules(image, guid))
    if found:
        code, item = found[0]
        doubt = doubt_about(guid, item, code, [one for one, _ in found[1:]])
        return Found(code, image, {'item': item}, [], guid=guid, doubt=doubt)
    whole = tree_of(image, a, other or a.module)
    image = image or image_of(whole)
    files = [file for file in whole.files if file.guid == guid]
    able = [file for file in files if file.module is not None]
    show(whole.problems, a.log)
    if not able:
        raise Unusable('%s has no module' % guid if files else "%s isn't in the image" % guid)
    first = able[0]
    line = {'item': first.reference, **({'text': first.name} if first.name else {})}
    doubt = doubt_about(guid, first.reference, first.module, (file.module for file in able[1:]))
    return Found(first.module, image, line, whole.problems, whole, guid, doubt)


def image_of(files):
    """The image that a tree is about, which begins its data. The file is not read again, as only the hash of these
    bytes was checked"""
    return bytes(files.data[:files.image['size']])


def show(problems, is_all):
    for text in problems if is_all else problems[:MOST_PROBLEMS]:
        print('uefiemulate: in the image: ' + text, file=sys.stderr)
    if len(problems) > MOST_PROBLEMS and not is_all:
        print('uefiemulate: %d more like this, --log shows them' % (len(problems) - MOST_PROBLEMS), file=sys.stderr)


def end_of(a):
    """When all runs are over, counted from now. Without a limit by the user, each image has its own"""
    return time.monotonic() + (a.total_seconds or max(TOTAL_SECONDS, TOTAL_CALLS * a.seconds))


def runner_of(a, found, log):
    options = {'ports': dict(a.port), 'msrs': dict(a.msr), 'memory': dict(a.memory), 'stand_ins': dict(a.stand_in),
               'cpuid': dict(a.cpuid), 'seconds': a.seconds, 'until': a.until or end_of(a), 'address': a.at}
    if a.kind == 'pei':
        return pei.Pei(found.image, pei.Options(boot_mode=a.boot_mode, named=found.guid,
                                                installed_only=a.installed_only, hardware=a.hardware,
                                                volume_hobs=a.volume_hobs,
                                                first=tuple(a.first), reads=a.reads, **options), log, found.files)
    options.update(variables=dict(a.variable), events=tuple(a.event), first=tuple(a.first), alone=a.alone,
                   hobs=tuple(a.hob), late_volumes=a.late_volumes, named=found.guid, reads=getattr(a, 'reads', False))
    runner = smm.Smm if a.kind == 'smm' else dxe.Dxe
    return runner(found.image, dxe.Options(**options), log, found.files)


def compare_images(a):
    """Runs the PEI core of the original and of each changed image, and prints what is different"""
    if a.memory_at in a.leave_out:
        raise Unusable('%s can not be both left out and replaced by the memory training' % a.memory_at)
    if a.control and not (a.changed or a.flip):
        raise Unusable(NOTHING_CHANGED)
    original = read(a.original)
    changed = [(path, copy_of(path, original)) for path in a.changed]
    others = itertools.chain(changed, flipped(original, a.original, a.flip))

    def log(line):
        if a.log:
            print(line, file=sys.stderr)

    def run_core(image, setup, places=()):
        runner = core.Core(image, options, log, setup, places)
        try:
            return runner.run(), runner.flash
        finally:
            runner.close()
    tell = ForPrograms if a.utef else ForPeople
    try:
        options = phase.Options(ports=dict(a.port), msrs=dict(a.msr), memory=dict(a.memory), cpuid=dict(a.cpuid),
                                seconds=a.seconds, until=end_of(a))
        known = core.Core(original, options, log).modules()
        with ended_by_interrupt():
            setup = core.find_setup(original, options, log, a.leave_out, a.memory_at)
            ran = run_core(original, setup)
            first = ran[0]
            known |= {guid for guid, _ in first.started}  # Also those in packed volumes
            for guid in (*a.leave_out, *([a.memory_at] if a.memory_at else [])):
                if guid not in known:
                    raise Unusable("%s isn't a module that the core finds in the image" % guid)
            tell.original(original, ran, setup)
            again, words = None, []

            def ask(content, where):
                nonlocal again, setup
                ran.append(None)
                try:
                    again = again or run_core(original, setup)[0]
                    found = run_core(content, setup, where)
                except (core.NoCore, volumes.DamagedImage) as error:
                    return compare.Answer(compare.NO_ANSWER, [str(error)], [])
                except AllOver:
                    return TOO_LATE
                if len(ran) == 1:  # All others are about copies for the control, and each has a whole image
                    ran[0] = found
                setup = core.learned(setup, found[0])._replace(seconds=setup.seconds)
                return compare.answer(first, again, found[0], where)
            for path, content in others:
                ran = []  # A (Run, Flash) for each question, or None. The first one is about the image itself
                options = options if a.total_seconds else dataclasses.replace(options, until=end_of(a))
                where = compare.places(original, content)
                if not where:
                    answer = compare.Answer(compare.SAME, ['it is the same as the original'], [])
                else:
                    answer = controlled(a, original, content, where, ask)
                words.append(answer.word)
                tell.changed(path, content, ran[0] if ran else None, answer, setup)
    except AllOver:
        tell.original(original, None, None)
        for path, content in others:
            tell.changed(path, content, None, TOO_LATE, None)
        return NO_ANSWER
    except (core.NoCore, volumes.DamagedImage) as error:
        raise Unusable('%s: %s' % (a.original, error), report.WRONG_FILE) from None
    except ValueError as error:
        raise Unusable(error) from None
    return NO_ANSWER if not words and not first.has_memory else code_of(words)


def compare_runs(a, found, first):
    """Runs the module with each changed image, and prints what is different. `first` is the result of the original"""
    def run_with(found, reads):
        runner = runner_of(argparse.Namespace(**{**vars(a), 'reads': reads}), found, lambda line: None)
        try:
            with ended_by_interrupt():
                return runner.run(found.module), runner.flash
        finally:
            runner.close()
    again, words = None, []

    def ask(content, where):
        nonlocal again
        began = time.monotonic()
        try:
            other = named(argparse.Namespace(**{**vars(a), 'image': path, 'content': content}))
            a.until += time.monotonic() - began  # What UEFIExtract takes does not count
            again = again or run_with(found, False)[0]
            return compare.answer_of_module(first, again, *run_with(other, [place[:2] for place in where]), where)
        except (Unusable, tree.NoTree, ValueError) as error:
            return compare.Answer(compare.NO_ANSWER, [str(error)], [])
    copies = ((path, copy_of(path, found.image)) for path in a.changed)
    for path, content in itertools.chain(copies, flipped(found.image, a.image, a.flip)):
        a.until = a.until if a.total_seconds else end_of(a)
        answer = controlled(a, found.image, content, compare.places(found.image, content), ask)
        words.append(answer.word)
        show_answer(path, answer)
    return code_of(words)


def code_of(words):
    """The exit code for the answers about changed images"""
    if compare.DIFFERENT in words:
        return report.ENDED_OTHERWISE
    return NO_ANSWER if compare.NO_ANSWER in words else report.RETURNED


def show_answer(path, answer):
    print('\n  '.join(['%s: %s' % (path, answer.word.upper()), *answer.reasons, *answer.places]), flush=True)


def core_lines(run, setup):
    """What the core of the original did, and what was not its own work"""
    lines = ['Original: %d modules started, %s, %s, ended: %s' % (
        len({guid for guid, _ in run.started}), 'memory installed' if run.has_memory else 'no memory',
        compare.boot_mode_text(run.boot_mode), compare.ending_text(run))]
    lines += [text for _, text, _ in changes_of(run, setup)]
    if run.made_up:
        lines.append('Made up: %d registers and other things, which --log names' % len(run.made_up))
    return lines


def changes_of(run, setup):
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


NOTHING_KNOWN = 'Original: nothing is known, as %s' % TOO_LATE.reasons[0]


class ForPeople:
    """Prints what pei-core has to say as text. `ran` is a (Run, Flash), or None if the time was over before"""
    @staticmethod
    def original(_image, ran, setup):
        print('\n'.join(core_lines(ran[0], setup)) if ran else NOTHING_KNOWN, flush=True)

    @staticmethod
    def changed(path, _image, _ran, answer, _setup):
        show_answer(path, answer)


class ForPrograms:
    """The same, but a stream for each image. Its exit code is the one that it would have alone"""
    @staticmethod
    def original(image, ran, setup):
        said = changes_of(ran[0], setup) if ran else [(core_stream.CODES[compare.NO_ANSWER], NOTHING_KNOWN, '')]
        code = report.RETURNED if ran and ran[0].has_memory else NO_ANSWER
        put(core_stream.stream(image, code, ran, said))

    @staticmethod
    def changed(path, image, ran, answer, setup):
        said = [*core_stream.about_answer(path, answer), *(changes_of(ran[0], setup) if ran else [])]
        put(core_stream.stream(image, code_of([answer.word]), ran, said))


def put(stream):
    sys.stdout.buffer.write(stream)
    sys.stdout.buffer.flush()


def run(arguments):
    a = parser().parse_args(arguments)
    if a.kind == 'pei-core':
        return compare_images(a)
    a.until = a.content = None
    changed = '--changed' if getattr(a, 'changed', []) else '--flip' if getattr(a, 'flip', []) else ''
    if changed and (a.utef or a.tree or not a.image):
        raise Unusable('%s needs the original as --image, and does not go with --utef or --tree' % changed)
    if getattr(a, 'control', False) and not changed:
        raise Unusable(NOTHING_CHANGED)
    smi, buffer_file, registers = getattr(a, 'smi', None), getattr(a, 'buffer', None), getattr(a, 'register', [])
    if smi is None and (buffer_file or registers):
        raise Unusable('--buffer and --register go with --smi, which calls the handlers')
    buffer = read(buffer_file) if buffer_file else b''
    if buffer_file and not buffer:
        raise Unusable('%s is empty: leave out --buffer to call the handlers without a buffer' % buffer_file)
    if not buffer and smm.BUFFER in dict(registers).values():
        raise Unusable('a register can only have the address of the buffer with --buffer')
    try:
        found = named(a)
    except tree.NoTree as error:
        raise Unusable(error, report.WRONG_FILE) from None
    except volumes.DamagedImage as error:
        raise Unusable('%s: %s' % (a.image, error), report.WRONG_FILE) from None
    if found.doubt:
        found.problems.append(found.doubt)
        show([found.doubt], a.log)
    try:
        runner = runner_of(a, found, lambda line: print(line, file=sys.stderr) if a.log else None)
    except volumes.DamagedImage as error:
        raise Unusable('%s: %s' % (a.image or a.tree, error), report.WRONG_FILE) from None
    except ValueError as error:
        raise Unusable(error) from None
    a.until = runner.options.until
    if runner.flash.problem:
        found.problems.append(runner.flash.problem)
        show(found.problems[-1:], a.log)
    called = not_called = result = None
    try:
        with ended_by_interrupt():
            result = runner.run(found.module)
            called = runner.smi(smi, buffer, dict(registers)) if smi is not None else None
    except ValueError as error:
        if result is None or report.exit_code(result) == report.RETURNED:
            word = report.WRONG_ARGUMENTS if result else report.WRONG_FILE
            raise Unusable('%s: %s' % (a.module, error), word) from None
        not_called = error  # The result of the entry can say why
    finally:
        runner.close()
    code = report.exit_code(result)
    if called is not None and report.smi_code(called, result.bits) != report.RETURNED:
        code = report.ENDED_OTHERWISE
    if a.utef:
        described = report.described(found.image) if found.image else None
        call = (called, smi, bool(buffer)) if called is not None else None
        sys.stdout.buffer.write(report.as_stream(result, code, found.line, described, found.problems, call,
                                                 str(not_called or '')))
    else:
        print(report.as_text(result))
        if called is not None:
            print('\n'.join(report.smi_lines(called, smi, result.bits, bool(buffer))))
        if not_called:
            print('Not called: %s' % not_called)
    return compare_runs(a, found, result) if changed else code


def main(arguments=None):
    for stream in (sys.stdout, sys.stderr):  # A name that the terminal's encoding can't show is written out
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(errors='backslashreplace')
    try:
        return run(arguments)
    except KeyboardInterrupt:
        return INTERRUPTED
    except Unusable as error:
        print('uefiemulate: %s' % error, file=sys.stderr)
        if '--utef' in (sys.argv[1:] if arguments is None else arguments):
            sys.stdout.buffer.write(report.problem_stream(str(error), error.word))
        return WRONG


if __name__ == '__main__':
    sys.exit(main())
