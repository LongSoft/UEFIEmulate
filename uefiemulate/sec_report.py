# SPDX-License-Identifier: BSD-2-Clause
"""What the sec command tells about the SEC code of an image, as text for people and as a stream in UTEF for programs"""
from uefiemulate import compare, guids, report
from uefiemulate.report import MAIN

MOST_CODES = 32  # That are shown, the last ones
BITS = 32  # Only a status needs them, and SEC code returns none
OPTIONS = {'memory': '--memory', 'ports': '--port', 'msrs': '--msr', 'pci': '--pci'}


def as_text(run, missing=None):
    """What the SEC code of the original did, with which guess of what was missing, and what nobody described"""
    if run.core:
        lines = ['Original: %s%s' % (_hand_over(run), ', but only with a guess' if missing else '')]
    else:
        lines = ['Original: ' + compare.no_hand_over(run)]
        if run.last:
            lines.append('Last writes: ' + compare.writes_text(run.last))
    lines += [text for _, text in _about_guess(missing)]
    if run.codes:
        codes = ' '.join('%X' % value for _, value in run.codes[-MOST_CODES:])
        left = len(run.codes[:-MOST_CODES])
        lines.append('Port 80h: %s%s' % (codes, ', after %d others' % left if left else ''))
    if run.codes_left:
        lines.append('Port 80h: %d more codes are not listed' % run.codes_left)
    if run.made_up:
        lines.append('Made up: %d registers and other things, which --log names' % len(run.made_up))
    return '\n'.join(lines)


def as_stream(image, exit_code, ran, missing=None, said=()):
    """`ran` is the (Run, Flash) of the SEC code, or None if it didn't come to an end, and `missing` is that of the
    original. `said` has the messages about the whole image. The format has no ending for code that hands over"""
    lines = list(said)
    if ran:
        run, flash = ran
        module = {'kind': 'module', 'id': MAIN, 'role': 'main'}
        if run.file is not None:
            place = flash.reference(run.file)
            name = run.names.get(place['guid'])
            module.update({'item': place, **({'text': name[:guids.MOST_LETTERS]} if name else {})})
        lines = [module, *lines, *(report.message(code, text, 'warning') for code, text in _about_guess(missing))]
        if run.core:
            text = _hand_over(run)
            lines.append(report.message('hands-over', text[0].upper() + text[1:], module=MAIN, **{
                'x-guid': run.core, 'x-address': '%#x' % run.ending.address}))
        else:
            lines.append(report.call_line('entry', run.ending, BITS))
            if run.last:
                text = 'Last writes: ' + compare.writes_text(run.last)
                lines.append(report.message('last-writes', text, module=MAIN))
        lines += report.code_lines([], {}, run.codes, run.codes_left)
        lines += [{'kind': 'made-up', 'text': name, 'times': times} for name, times in run.made_up.items()]
    return report.stream_of(image, lines, exit_code)


def _hand_over(run):
    name = run.names.get(run.core)
    return 'hands over to %s, at %Xh' % ('%s %s' % (guids.title(name), run.core) if name else guids.named(run.core),
                                         run.ending.address)


def _about_guess(missing):
    """The (code, sentence) of what a search for missing values had"""
    if missing and missing.values:
        yield 'guess', 'Guess: %s, found in %d run%s' % (' '.join(map(option_of, missing.values)), missing.tries,
                                                         '' if missing.tries == 1 else 's')
        yield 'without-guess', 'Without it: ' + compare.no_hand_over(missing.without)
    elif missing and missing.tries:
        yield 'no-guess', ('Guess: none, as %d runs with other values of registers did not hand over either' %
                           missing.tries)


def option_of(place):
    """The argument that gives a (kind, number, value) to a register"""
    kind, number, value = place
    name = '%X' % number
    if kind == 'pci':
        name = '%X:%X.%X:%X' % (number >> 16 & 0xFF, number >> 11 & 0x1F, number >> 8 & 7,
                                number & 0xFF | number >> 16 & 0xF00)
    return '%s %s=%X' % (OPTIONS[kind], name, value)
