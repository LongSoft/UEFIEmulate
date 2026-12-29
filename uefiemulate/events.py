# SPDX-License-Identifier: BSD-2-Clause
"""Events and their notifications, which come by their levels"""
import collections
import re

from uefiemulate import phase
from uefiemulate.machine import AllOver, Ending, is_all_over
from uefiemulate.phase import INVALID_PARAMETER, NOT_READY, OUT_OF_RESOURCES, SUCCESS, UNSUPPORTED

# Bits of an event's kind, and two kinds that stand for a group
TIMER, RUNTIME, RUNTIME_CONTEXT, ON_WAIT, ON_SIGNAL = 0x80000000, 0x40000000, 0x20000000, 0x100, 0x200
ON_EXIT_BOOT, ON_ADDRESS_CHANGE = 0x201, 0x60000202
APPLICATION, HIGHEST = 4, 31  # Levels. A notification has one between them
CANCEL, PERIODIC, RELATIVE = 0, 1, 2  # What a timer does
MOST_NOTIFICATIONS = 1000  # In a chain, where each one lets the next one come. Nobody has so many, unless it is endless
MOST_LOOKS = 1000  # Of one wait at its list, while each look runs a notification
ENDLESS = 'it asks for one notification after another'
_NEXT = object()  # What a look at one event of a wait gives when the wait goes on

END_OF_DXE = '02CE967A-DD7E-4FFC-9EE7-810CF0470880'
READY_TO_BOOT, AFTER_READY_TO_BOOT = '7CE88FB3-4BD7-4679-87A8-A8D8DEE50D2B', '3A2A00AD-98B9-4CDF-A478-702777F1C10B'
BEFORE_EXIT_BOOT, EXIT_BOOT = '8BE0E274-3970-4B44-80C5-1AB9502F3BFC', '27ABF055-B1B8-4C26-8048-748F37BAA2DF'
ADDRESS_CHANGE = '13FA7698-C831-49C7-87EA-8F43FCC25196'
READY_TO_LOCK = '60FF8964-E906-41D0-AFED-F241E974E08E'
SMM_END_OF_DXE, SMM_READY_TO_LOCK = '24E70042-D5C5-4260-8C39-0AD3AA32E93D', '47B7FA8C-F4BD-4AF6-8200-333086F0D2C8'
PROTOCOLS = READY_TO_LOCK, SMM_END_OF_DXE, SMM_READY_TO_LOCK  # No groups of events, but drivers wait for them like that
# What the user can let happen when the entry is over, with the groups that hear of it one after another
MOMENTS = {'end-of-dxe': (END_OF_DXE,), 'ready-to-lock': (READY_TO_LOCK,),
           'ready-to-boot': (READY_TO_BOOT, AFTER_READY_TO_BOOT),
           'exit-boot-services': (BEFORE_EXIT_BOOT, EXIT_BOOT), 'virtual-address-change': (ADDRESS_CHANGE,)}
NAMES = {END_OF_DXE: 'end-of-dxe', READY_TO_BOOT: 'ready-to-boot', AFTER_READY_TO_BOOT: 'after-ready-to-boot',
         BEFORE_EXIT_BOOT: 'before-exit-boot-services', EXIT_BOOT: 'exit-boot-services',
         ADDRESS_CHANGE: 'virtual-address-change', READY_TO_LOCK: 'ready-to-lock',
         SMM_END_OF_DXE: 'smm-end-of-dxe', SMM_READY_TO_LOCK: 'smm-ready-to-lock'}
GUID = re.compile(r'[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}')
OWN_SIGNAL, CHECK, WAIT, A_TIMER = 'SignalEvent', 'CheckEvent', 'WaitForEvent', 'timer'  # Causes of notifications


def groups(name):
    """The GUIDs of the groups that hear of something, which can also be the GUID of a group itself. A GUID is written
    in capitals, in whichever case it was given"""
    if name not in MOMENTS and not GUID.fullmatch(name):
        raise ValueError('there is no event "%s", but %s, and groups by their GUID' % (name, ', '.join(MOMENTS)))
    return MOMENTS.get(name, (name.upper(),))


class Event:
    """`owner` is the Driver whose notification it is. Its function can lie anywhere in memory, so its place does not
    always tell"""
    def __init__(self, address, kind, level, function, context, group, owner):
        self.address, self.kind, self.level, self.owner = address, kind, level, owner
        self.function, self.context, self.group = function, context, group
        self.is_signaled, self.timer, self.was_told = False, CANCEL, False
        self.arguments, self.running_level, self.has_status = (address, context), level, False


class _Wait:
    """A wait for the events of a list, with how often it looked at all of them, and how many notifications had come in
    the run when the last look began"""
    def __init__(self, count, addresses, result):
        self.count, self.addresses, self.result, self.looks, self.told = count, addresses, result, 0, 0


class Registration:
    """`new` are the interfaces that came since, and that nobody asked for yet"""
    def __init__(self, guid, event):
        self.guid, self.event, self.new = guid, event, []


class Events:
    """The part of a phase that has the services for events. The phase has the `machine` and its `handles`"""
    def _start_events(self):
        self.level, self.events, self.registrations = APPLICATION, {}, {}
        self.due = []  # The (event, cause, length) of each one that has to come, with the length of its chain so far
        self.chain = 0  # The length of the chain that the notification ends which runs now, or 0 while none runs
        self.told = 0  # How many notifications came in this run
        self.endings_before = phase.Kept()  # The (cause, Ending, GUID) of each failed one of a driver before the module
        self.too_many = False  # Whether a chain of the module had too many, and the run or call has to end with that

    # Notifications

    def _next_due(self):
        """The one of the highest level that may come now, and the first of these. A chain that is too long ends the
        run if it is the module's, and is dropped if it is that of a driver before the module"""
        while True:
            best = max(self.due, key=lambda one: one[0].level, default=None)
            if best is None or best[0].level <= self.level:
                return None
            event, cause, length = best
            if length > MOST_NOTIFICATIONS and event.owner.is_main:
                self.too_many = True
                self._forget_due()
                return None
            self.due.remove(best)
            if event.kind & ON_SIGNAL:
                event.is_signaled = False
            if length <= MOST_NOTIFICATIONS:
                event.was_told = True
                self.told += 1
                return best
            self._note_ending(event, cause, Ending('limit', 0, event.function, ENDLESS))

    def _forget_due(self):
        for event, *_ in self.due:
            if event.kind & ON_SIGNAL:
                event.is_signaled = False
        self.due.clear()

    def _ask_for(self, event, cause):
        self.due.append((event, cause, self.chain + 1))

    def _run_due(self, then=lambda: SUCCESS):
        """For a service to return: what is due runs first, and then() gives the status"""
        due = self._next_due()
        if due is None:
            return then()
        event, cause, length = due
        before, depth = (self.level, self.chain, self.shown), len(self.running)
        self.level, self.chain, self.shown = event.running_level, length, {}
        self.running.append(event.owner)

        def after(value):
            del self.running[depth:]
            self.level, self.chain, self.shown = before
            self._note_ending(event, cause, Ending('returned', value if event.has_status else 0, event.function, ''))
            return self._run_due(then)
        return self.machine.invoke(event.function, event.arguments, after)

    def _past_limit(self):
        """The Ending of a run or a call that had too many notifications, or None"""
        return Ending('limit', 0, 0, ENDLESS) if self.too_many else None

    def _call_due(self):
        """Runs what is due while no code of a driver runs. Returns the Ending of one of the module's that didn't
        return, or None"""
        self.level, self.chain = APPLICATION, 0
        while True:
            due = self._next_due()
            if due is None:
                return self._past_limit()
            event, cause, self.chain = due
            self.level, self.shown = event.running_level, {}
            ending = self._call_notification(event)
            self.level, self.chain = APPLICATION, 0
            if ending.kind == 'returned' and not event.has_status:
                ending = ending._replace(value=0)
            self._note_ending(event, cause, ending)
            if ending.kind != 'returned' and event.owner.is_main:
                return ending

    def _call_notification(self, event):
        """Runs the function of a notification. One of a driver before the module gets the time of such a driver, and
        the driver runs while its function does"""
        with self._running(event.owner):
            if event.owner.is_main:
                return self.machine.call(event.function, *event.arguments)
            seconds, self.machine.seconds = self.machine.seconds, self.options.needed_seconds
            try:
                ending = self.machine.call(event.function, *event.arguments)
            finally:
                self.machine.seconds = seconds
            if is_all_over(ending):
                raise AllOver(ending)
            return ending

    def _note_ending(self, event, cause, ending):
        """The module's endings are kept, and in a call those of all drivers. In the run, a notification of a driver
        before the module that did not return without an error is kept with that driver's GUID: it is listed, and it
        does not count for the exit code"""
        owner, is_failure = event.owner, self._is_failure(ending)
        if self._is_listed('notifications', (cause, ending), owner):
            self.endings.append((cause, ending), is_failure)
        elif is_failure:
            self.endings_before.append((cause, ending, owner.name))
            label = owner.file.title if owner.file else owner.name
            self.lines.append('a notification of %s, for %s, ended otherwise: %s' % (label, cause, ending.reason))

    def _signal(self, event, cause):
        if event.is_signaled:
            return
        event.is_signaled = True
        if event.kind & ON_SIGNAL:
            self._ask_for(event, cause)

    def _signal_group(self, guid, cause):
        for event in list(self.events.values()):
            if event.group == guid:
                self._signal(event, cause)

    def _signal_all(self):
        """What the user wants to happen after the entry. Returns the Ending of a notification that didn't return"""
        for guids in self.signals:
            for guid in guids:
                ending = self._let_happen(guid)
                if ending:
                    return ending
        return None

    def _let_happen(self, guid):
        if guid in PROTOCOLS:
            self._add(self._new_handle(), guid, 0, None)
        else:
            self._signal_group(guid, NAMES.get(guid, guid))
        return self._call_due()

    def _waits_for(self):
        """What would have to happen before notifications of the module come that didn't come yet"""
        found, guids_of = [], collections.defaultdict(list)  # The GUIDs that each event is registered for, in one pass
        for one in self.registrations.values():
            guids_of[id(one.event)].append(one.guid)
        for event in self.events.values():
            if not event.kind & ON_SIGNAL or event.was_told or not event.owner.is_main:
                continue
            guids = guids_of[id(event)]
            found += [NAMES.get(guid, guid) for guid in guids if not self.handles.of(guid)]
            if event.group:
                found.append(NAMES.get(event.group, event.group))
            if event.timer != CANCEL:
                found.append(A_TIMER)
        return list(dict.fromkeys(found))

    # Services for events

    def _raise_level(self, level):
        before, self.level = self.level, level
        return before

    def _restore_level(self, level):
        self.level = level
        return self._run_due()

    def _create_event(self, kind, level, function, context, result):
        return self._create_event_in(kind, level, function, context, 0, result)

    def _create_event_in(self, kind, level, function, context, group, result):
        guid = self._guid(group) if group else None
        if kind in (ON_EXIT_BOOT, ON_ADDRESS_CHANGE):
            if group:
                return self._error(INVALID_PARAMETER)
            guid = EXIT_BOOT if kind == ON_EXIT_BOOT else ADDRESS_CHANGE
            kind = ON_SIGNAL
        notified = kind & (ON_WAIT | ON_SIGNAL)
        if not result or kind & ~(TIMER | RUNTIME | RUNTIME_CONTEXT | ON_WAIT | ON_SIGNAL) or (
                notified == ON_WAIT | ON_SIGNAL) or notified and (
                not function or not APPLICATION < level < HIGHEST):
            return self._error(INVALID_PARAMETER)
        if len(self.events) >= phase.MOST_LIVING:
            return self._error(OUT_OF_RESOURCES)
        address = self._new_handle()
        self.events[address] = Event(address, kind, level, function, context, guid, self._owner_of(function))
        self.machine.put(result, address)
        return SUCCESS

    def _signal_event(self, address):
        event = self.events.get(address)
        if event is None:
            return self._error(INVALID_PARAMETER)
        self._signal(event, OWN_SIGNAL)
        if event.group:
            self._signal_group(event.group, OWN_SIGNAL)
        return self._run_due()

    def _close_event(self, address):
        event = self.events.pop(address, None)
        if event is None:
            return self._error(INVALID_PARAMETER)
        self.due = [one for one in self.due if one[0] is not event]
        for key in [key for key, one in self.registrations.items() if one.event is event]:
            del self.registrations[key]
        return SUCCESS

    def _set_timer(self, address, timer, _time):
        event = self.events.get(address)
        if event is None or not event.kind & TIMER or timer > RELATIVE:
            return self._error(INVALID_PARAMETER)
        event.timer = timer
        return SUCCESS

    def _take_signal(self, event):
        """Whether it is signaled, which is over with that. Time passes as soon as somebody waits for it"""
        if not event.is_signaled and event.timer != CANCEL:
            self.machine.make_up('time of a timer')
            event.is_signaled = True
            if event.timer == RELATIVE:
                event.timer = CANCEL
        was, event.is_signaled = event.is_signaled, False
        return was

    def _ask(self, event, cause, then):
        """Runs the notification of an event that finds out whether it is signaled"""
        if not any(one[0] is event for one in self.due):
            self._ask_for(event, cause)
        return self._run_due(then)

    def _check(self, address):
        event = self.events.get(address)
        if event is None or event.kind & ON_SIGNAL:
            return self._error(INVALID_PARAMETER)

        def answer():
            return SUCCESS if self._take_signal(event) else self._error(NOT_READY)
        if event.is_signaled or not event.kind & ON_WAIT:
            return answer()
        return self._ask(event, CHECK, answer)

    def _wait(self, count, addresses, result):
        if not count or not addresses or not result:
            return self._error(INVALID_PARAMETER)
        if self.level != APPLICATION:
            return self._error(UNSUPPORTED)
        return self._wait_from(_Wait(count, addresses, result), 0)

    def _wait_from(self, wait, first):
        """Looks at the events of a list from the one with this number on, and again from the start for as long as
        notifications come, as each one can signal an event of the list. A notification that has to run first lets the
        wait go on from the next event. Once the run is past its limit, nothing more is asked"""
        while wait.looks < MOST_LOOKS:
            told = self.told if first == 0 else wait.told
            wait.told = told
            for number in range(first, wait.count):
                if self.too_many:
                    return self._error(UNSUPPORTED)  # It ends with the limit, see `_past_limit`
                self.machine.check_time()
                event = self.events.get(self.machine.number(wait.addresses + number * self.machine.registers.size))
                if event is None or event.kind & ON_SIGNAL:
                    self.machine.put(wait.result, number)
                    return self._error(INVALID_PARAMETER)
                if event.is_signaled or event.timer != CANCEL or event.kind & ON_WAIT:
                    status = self._look_at(event, number, wait)
                    if status is not _NEXT:
                        return status
            wait.looks, first = wait.looks + 1, 0
            if self.told == told:
                break
        return self.machine.stop('waits', 0, 'it waits for an event that never comes')

    def _look_at(self, event, number, wait):
        """Whether an event of the list is signaled, asking its notification first if it has one. When the answer is
        there at once and the event is not signaled, _NEXT says that the wait goes on with the next one. That is a loop
        here and not a call, so a list does not nest the calls as deep as it is long. Otherwise this gives the status
        of the wait, or, when a notification has to run first, what the wait gets after it"""
        at_once = [True]

        def answer():
            if self._take_signal(event):
                self.machine.put(wait.result, number)
                return SUCCESS
            if at_once[0]:
                return _NEXT
            return self._wait_from(wait, number + 1)
        if event.is_signaled or event.timer != CANCEL or not event.kind & ON_WAIT:
            status = answer()
        else:
            status = self._ask(event, WAIT, answer)
        at_once[0] = False
        return status

    # Protocols that come later

    def _notify(self, guid, address, result):
        if not guid or not result or address not in self.events:
            return self._error(INVALID_PARAMETER)
        guid, key = self._guid(guid), self._new_handle()
        self.registrations[key] = Registration(guid, self.events[address])
        self.machine.put(result, key)
        self._interfaces(guid)  # One that the emulator has for it comes now
        return self._run_due()

    def _announce(self, interface):
        """Tells those who wait for a protocol that it is there, or there anew"""
        for one in list(self.registrations.values()):
            if one.guid == interface.guid:
                one.new.append(interface)
                self._signal(one.event, NAMES.get(interface.guid, interface.guid))

    def _next_new(self, key):
        """The next interface that came since somebody registered, or None. It stays the next one until _pass_new"""
        new = self.registrations[key].new
        while new and self.handles.get(new[0].handle, new[0].guid) is not new[0]:
            del new[0]
        return new[0] if new else None

    def _pass_new(self, key):
        """The caller has the next interface now"""
        del self.registrations[key].new[0]
