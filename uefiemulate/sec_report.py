# SPDX-License-Identifier: BSD-2-Clause
"""What the sec command tells about the SEC code of an image"""
from uefiemulate import compare, guids

MOST_CODES = 32  # That are shown, the last ones


def as_text(run):
    """What the SEC code of the original did, and what nobody described"""
    if run.core:
        name = run.names.get(run.core)
        lines = ['Original: hands over to %s, at %Xh' % (
            '%s %s' % (guids.title(name), run.core) if name else guids.named(run.core), run.ending.address)]
    else:
        lines = ['Original: ' + compare.no_hand_over(run)]
        if run.last:
            lines.append('Last writes: ' + compare.writes_text(run.last))
    if run.codes:
        codes = ' '.join('%X' % value for _, value in run.codes[-MOST_CODES:])
        left = len(run.codes[:-MOST_CODES])
        lines.append('Port 80h: %s%s' % (codes, ', after %d others' % left if left else ''))
    if run.codes_left:
        lines.append('Port 80h: %d more codes are not listed' % run.codes_left)
    if run.made_up:
        lines.append('Made up: %d registers and other things, which --log names' % len(run.made_up))
    return '\n'.join(lines)
