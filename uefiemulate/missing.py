# SPDX-License-Identifier: BSD-2-Clause
"""Finds the registers whose values SEC code needs to go on. A board without a chipset has 0 there"""
import collections

from uefiemulate.board import GIVEN_UP
from uefiemulate.machine import AllOver

VALUES = 0x80, 0xFFFFFFFF  # The bit by which most hardware says that it is ready, and all bits
MOST_VALUES = 3  # That are needed together
# For each try, as most of them end in the loop that they are about. The one that gets furthest has another run without
TRY_LOOKS, TRY_SECONDS = 300000, 10
CUT_SHORT = GIVEN_UP, 'limit'

# values has the (kind, number, value) of each register that the code needs to hand over, with the kinds that Options
# have, or nothing if no run handed over. tries is the number of runs, and without the Run without these values
Missing = collections.namedtuple('Missing', 'values tries without')


def find(run, first, seconds):
    """(Missing, the Run with its values, or the first one again). run(values, **limits) gives the Run with some, and
    can take so many seconds"""
    limits = {'most_looks': TRY_LOOKS, 'seconds': min(TRY_SECONDS, seconds)}
    values, furthest, tries = (), first, 0
    try:
        while len(values) < MOST_VALUES and not furthest.core:
            best, best_values = furthest, None
            for one in [(*place, value) for value in VALUES for place in furthest.asked]:
                now, tries = run((*values, one), **limits), tries + 1
                if now.core or len(now.code) > len(best.code):
                    best, best_values = now, (*values, one)
                if now.core:
                    break
            if not best_values:
                break
            values, furthest = best_values, best
            if best.ending.kind in CUT_SHORT:
                furthest, tries = run(values), tries + 1
    except AllOver:
        pass
    return (Missing(values, tries, first), furthest) if furthest.core else (Missing((), tries, first), first)
