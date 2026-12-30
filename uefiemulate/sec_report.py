# SPDX-License-Identifier: BSD-2-Clause
"""What the sec command tells about the SEC code of an image"""
from uefiemulate import compare, guids

MOST_CODES = 32  # That are shown, the last ones
OPTIONS = {'memory': '--memory', 'ports': '--port', 'msrs': '--msr', 'pci': '--pci'}


def as_text(run, missing=None):
    """What the SEC code of the original did, with which guess of what was missing, and what nobody described"""
    if run.core:
        name = run.names.get(run.core)
        lines = ['Original: hands over to %s, at %Xh%s' % (
            '%s %s' % (guids.title(name), run.core) if name else guids.named(run.core), run.ending.address,
            ', but only with a guess' if missing else '')]
    else:
        lines = ['Original: ' + compare.no_hand_over(run)]
        if run.last:
            lines.append('Last writes: ' + compare.writes_text(run.last))
    if missing and missing.values:
        lines += ['Guess: %s, found in %d runs' % (' '.join(map(option_of, missing.values)), missing.tries),
                  'Without it: ' + compare.no_hand_over(missing.without)]
    elif missing and missing.tries:
        lines.append('Guess: none, as %d runs with other values of registers did not hand over either' % missing.tries)
    if run.codes:
        codes = ' '.join('%X' % value for _, value in run.codes[-MOST_CODES:])
        left = len(run.codes[:-MOST_CODES])
        lines.append('Port 80h: %s%s' % (codes, ', after %d others' % left if left else ''))
    if run.codes_left:
        lines.append('Port 80h: %d more codes are not listed' % run.codes_left)
    if run.made_up:
        lines.append('Made up: %d registers and other things, which --log names' % len(run.made_up))
    return '\n'.join(lines)


def option_of(place):
    """The argument that gives a (kind, number, value) to a register"""
    kind, number, value = place
    name = '%X' % number
    if kind == 'pci':
        name = '%X:%X.%X:%X' % (number >> 16 & 0xFF, number >> 11 & 0x1F, number >> 8 & 7,
                                number & 0xFF | number >> 16 & 0xF00)
    return '%s %s=%X' % (OPTIONS[kind], name, value)
