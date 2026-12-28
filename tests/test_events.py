# SPDX-License-Identifier: BSD-2-Clause
import unittest.mock

import drivers
import test_smm
from drivers import ONE, THREE, TWO
from test_needed import PORTS
from uefiemulate import events, phase, report, smm, utef

EVENTS = '''
enum { TIMER = 0x80000000u, RUNTIME = 0x40000000, ON_WAIT = 0x100, ON_SIGNAL = 0x200, ON_EXIT_BOOT = 0x201 };
enum { APPLICATION = 4, CALLBACK = 8, NOTIFY = 16, HIGH = 31 };
enum { CANCEL, PERIODIC, RELATIVE };
static const Guid END_OF_DXE = { 0x02CE967A, 0xDD7E, 0x4FFC, { 0x9E, 0xE7, 0x81, 0x0C, 0xF0, 0x47, 0x08, 0x80 } };
static const Guid READY = { 0x7CE88FB3, 0x4BD7, 0x4679, { 0x87, 0xA8, 0xA8, 0xD8, 0xDE, 0xE5, 0x0D, 0x2B } };
static int count, order[8];
static System* the_system;
static void note(void* event, void* context) { (void)event; order[count++ & 7] = (int)(size)context; }
static void signal(void* event, void* context) { (void)context; count++; the_system->boot->signal(event); }
'''


class Events(drivers.Drivers):
    def test_order(self):
        """The higher level first, those of one level in their order, and none before its level allows it"""
        self.check('''
    void *one, *two, *three;
    CHECK(boot->event(ON_SIGNAL, CALLBACK, note, (void*)1, &one) == 0);
    CHECK(boot->event(ON_SIGNAL, NOTIFY, note, (void*)2, &two) == 0);
    CHECK(boot->event(ON_SIGNAL, CALLBACK, note, (void*)3, &three) == 0);
    CHECK(boot->raise_tpl(HIGH) == APPLICATION);
    CHECK(boot->signal(three) == 0 && boot->signal(one) == 0 && boot->signal(two) == 0 && boot->signal(one) == 0);
    CHECK(count == 0);
    boot->restore_tpl(CALLBACK);
    CHECK(count == 1 && order[0] == 2);
    boot->restore_tpl(APPLICATION);
    CHECK(count == 3 && order[1] == 3 && order[2] == 1);
    CHECK(boot->signal(one) == 0 && count == 4);
    return 0;''', EVENTS)

    def test_codes_of_many_notifications(self):
        """Each one that shows a code after a while is no loop with those before it, and the entry stays one"""
        more = EVENTS + PORTS + '''
static void show(void* event, void* context)
{
    (void)event; (void)context;
    the_system->boot->stall(500000);
    out8(0x80, 0x11);
}'''
        body = 'void* one; the_system = system; boot->event(ON_SIGNAL, CALLBACK, show, 0, &one);'
        for result in self.results(body + 'for (int i = 0; i < 40; i++) boot->signal(one); return 0;', more):
            self.assertEqual(result.ending[:2], ('returned', 0))
        for result in self.results(body + 'for (;;) { boot->signal(one); show(0, 0); }', more):
            self.assertEqual(result.ending.kind, 'loop')

    def test_codes_before_a_notification(self):
        """Those of the entry make no loop with those of a notification that comes behind it"""
        more = EVENTS + PORTS + '''
static void show(void* event, void* context)
{
    (void)event; (void)context;
    for (int i = 0; i < 15; i++) {
        the_system->boot->stall(500000);
        out8(0x80, 0x11);
    }
}'''
        for result in self.results('''
    void* event;
    the_system = system;
    CHECK(boot->event_ex(ON_SIGNAL, CALLBACK, show, 0, &END_OF_DXE, &event) == 0);
    show(0, 0);
    return 0;''', more, events=('end-of-dxe',)):
            self.assertEqual([one.kind for one in (result.ending, *(ending for _, ending in result.notifications))],
                             ['returned', 'returned'])

    def test_kept_lists_have_a_limit(self):
        """What a module does again and again is listed so often, and the number of the others is known"""
        body = '''
    void *one, *handle, *it;
    boot->event(ON_SIGNAL, CALLBACK, note, 0, &one);
    for (u32 i = 0; i < 500; i++) {
        Guid guid = { i, 0, 0x4000, { 0x80 } }, other = { i, 1, 0x4000, { 0x80 } };
        u16 name[2] = { (u16)(0x100 + i), 0 };
        size bytes = 0;
        handle = 0;
        boot->signal(one);
        boot->install(&handle, &guid, 0, 0);
        boot->locate(&other, 0, &it);
        system->runtime->variable(name, &ONE, 0, &bytes, 0);
    }
    return 0;'''
        with unittest.mock.patch.object(phase, 'MOST_KEPT', 100):
            for result in self.results(body, EVENTS):
                self.assertEqual(result.ending[:2], ('returned', 0))
                kept = {name: getattr(result, name) for name in ('notifications', 'installed', 'missing', 'variables')}
                self.assertEqual({name: len(content) for name, content in kept.items()}, dict.fromkeys(kept, 100))
                self.assertEqual(result.left_out, dict.fromkeys(kept, 400))
                self.assertIn('Not listed: 400 more notifications', report.as_text(result).splitlines())
                lines = utef.read(report.as_stream(result, 0, {}, None, ())).lines
                self.assertEqual([line['level'] for line in lines if line.get('code') == 'items-left-out'],
                                 ['warning'] * 4)
        self.assertLessEqual(len(self.log), 102)
        self.assertIn('more lines are left out', self.log[-1])

    def test_failure_past_the_limit_counts(self):
        """A notification that fails is no less wrong for coming late"""
        for count, code in ((101, 2), (150, 0)):
            for bits in self.BITS:
                with self.subTest(count=count, bits=bits):
                    module = test_smm.build('''
    void* registration;
    smm->notify(&ONE, on_told, &registration);
    for (int i = 0; i < 150; i++) { void* handle = 0; smm->install(&handle, &ONE, 0, 0); }
    return 0;''', '''
static int count;
static size on_told(const Guid* guid, void* interface, void* handle)
{
    (void)guid; (void)interface; (void)handle;
    return ++count == %d ? ERROR(9) : 0;
}''' % (count if code else 0), bits)
                    runner = smm.Smm(b'', smm.Options(), lambda line: None)
                    self.addCleanup(runner.close)
                    with unittest.mock.patch.object(phase, 'MOST_KEPT', 100):
                        result = runner.run(module)
                    self.assertEqual((result.ending[:2], report.exit_code(result)), (('returned', 0), code))
                    self.assertEqual(result.left_out['notifications'], 50 - bool(code))

    def test_too_many_events(self):
        """The memory of the emulator is not for the module to fill"""
        with unittest.mock.patch.object(phase, 'MOST_LIVING', 100):
            self.check('''
    void *it = 0, *handle;
    size status = 0;
    int i;
    for (i = 0; i < 200 && status == 0; i++) status = boot->event(0, 0, 0, 0, &it);
    CHECK(status == ERROR(RESOURCES) && i > 50 && boot->close_event(it) == 0 && boot->event(0, 0, 0, 0, &it) == 0);
    for (i = 0, status = 0; i < 200 && status == 0; i++) { handle = 0; status = boot->install(&handle, &ONE, 0, 0); }
    CHECK(status == ERROR(RESOURCES) && i > 50);
    return 0;''', EVENTS)

    def test_nested(self):
        """A notification can be interrupted by one of a higher level only"""
        more = EVENTS + '''
static void* high;
static void* low;
static void work(void* event, void* context)
{
    (void)event; (void)context;
    order[count++] = 1;
    the_system->boot->signal(low);
    the_system->boot->signal(high);
    order[count++] = 4;
}'''
        self.check('''
    void* one;
    the_system = system;
    boot->event(ON_SIGNAL, CALLBACK, work, 0, &one);
    boot->event(ON_SIGNAL, NOTIFY, note, (void*)2, &high);
    boot->event(ON_SIGNAL, CALLBACK, note, (void*)3, &low);
    boot->signal(one);
    CHECK(count == 4 && order[0] == 1 && order[1] == 2 && order[2] == 4 && order[3] == 3);
    return 0;''', more)

    def test_check(self):
        for result in self.check('''
    void *plain, *quiet, *own, *timer;
    CHECK(boot->event(0, 0, 0, 0, &plain) == 0 && boot->check(plain) == ERROR(NOT_READY));
    CHECK(boot->signal(plain) == 0 && boot->check(plain) == 0 && boot->check(plain) == ERROR(NOT_READY));
    CHECK(boot->event(ON_WAIT, CALLBACK, note, 0, &quiet) == 0);
    CHECK(boot->check(quiet) == ERROR(NOT_READY) && count == 1);
    the_system = system;
    CHECK(boot->event(ON_WAIT, CALLBACK, signal, 0, &own) == 0 && boot->check(own) == 0 && count == 2);
    CHECK(boot->event(TIMER, 0, 0, 0, &timer) == 0 && boot->check(timer) == ERROR(NOT_READY));
    CHECK(boot->set_timer(plain, RELATIVE, 5) == ERROR(INVALID) && boot->set_timer(timer, 3, 5) == ERROR(INVALID));
    CHECK(boot->set_timer(timer, RELATIVE, 5) == 0 && boot->check(timer) == 0);
    CHECK(boot->check(timer) == ERROR(NOT_READY) && boot->set_timer(timer, PERIODIC, 5) == 0);
    CHECK(boot->check(timer) == 0 && boot->check(timer) == 0 && boot->set_timer(timer, CANCEL, 0) == 0);
    CHECK(boot->check(timer) == ERROR(NOT_READY));
    return 0;''', EVENTS):
            self.assertEqual(result.made_up, {'time of a timer': 3})

    def test_wait(self):
        self.check('''
    void *list[2], *silent;
    size index = 9;
    boot->event(0, 0, 0, 0, &list[0]);
    boot->event(TIMER, 0, 0, 0, &list[1]);
    boot->event(ON_SIGNAL, CALLBACK, note, 0, &silent);
    boot->set_timer(list[1], RELATIVE, 100);
    CHECK(boot->wait(2, list, &index) == 0 && index == 1);
    boot->signal(list[0]);
    CHECK(boot->wait(2, list, &index) == 0 && index == 0 && boot->wait(0, list, &index) == ERROR(INVALID));
    list[1] = silent;
    CHECK(boot->wait(2, list, &index) == ERROR(INVALID) && index == 1);
    boot->raise_tpl(CALLBACK);
    CHECK(boot->wait(2, list, &index) == ERROR(UNSUPPORTED));
    return 0;''', EVENTS)

    def test_endless_wait(self):
        for result in self.results('''
    void* never;
    size index;
    boot->event(0, 0, 0, 0, &never);
    boot->wait(1, &never, &index);
    return 0;''', EVENTS):
            self.assertEqual(result.ending.kind, 'waits')
            self.assertIn('event', result.ending.reason)

    def test_endless_notifications(self):
        """A notification that signals its own event again comes for ever, so the run ends after a number of them"""
        for result in self.results('''
    void* again;
    the_system = system;
    boot->event(ON_SIGNAL, CALLBACK, signal, 0, &again);
    boot->signal(again);
    return 0;''', EVENTS):
            self.assertEqual(result.ending.kind, 'limit')
            self.assertIn('notification', result.ending.reason)

    def test_signals_one_after_another(self):
        """Each signal of the module starts a chain of its own, so many signals in a row are not one endless chain"""
        self.check('''
    void* one;
    CHECK(boot->event(ON_SIGNAL, CALLBACK, note, 0, &one) == 0);
    for (int i = 0; i < 1500; i++) CHECK(boot->signal(one) == 0);
    return 0;''', EVENTS)

    def test_signals_at_a_raised_level_are_no_chain(self):
        """A notification that waits for the level to fall does not make one chain of all that come in the meantime"""
        self.check('''
    void *low, *high;
    CHECK(boot->event(ON_SIGNAL, CALLBACK, note, (void*)1, &low) == 0);
    CHECK(boot->event(ON_SIGNAL, NOTIFY, note, (void*)2, &high) == 0);
    CHECK(boot->raise_tpl(CALLBACK) == APPLICATION && boot->signal(low) == 0);
    for (int i = 0; i < 1500; i++) CHECK(boot->signal(high) == 0);
    CHECK(count == 1500);
    boot->restore_tpl(APPLICATION);
    CHECK(count == 1501);
    return 0;''', EVENTS)

    def test_wait_looks_again(self):
        """An event can be signaled at a later look at the list, by its own notification or by that of another one"""
        more = EVENTS + '''
static void *own, *plain;
static void second(void* event, void* context) { (void)context; if (++count == 2) the_system->boot->signal(event); }
static void wake(void* event, void* context) { (void)event; (void)context; the_system->boot->signal(plain); }'''
        self.check('''
    void *other, *list[2];
    size index = 9;
    the_system = system;
    CHECK(boot->event(ON_WAIT, CALLBACK, second, 0, &own) == 0 && boot->event(0, 0, 0, 0, &plain) == 0);
    CHECK(boot->event(ON_WAIT, CALLBACK, wake, 0, &other) == 0);
    list[0] = plain;
    list[1] = own;
    CHECK(boot->wait(2, list, &index) == 0 && index == 1 && count == 2);
    list[1] = other;
    CHECK(boot->wait(2, list, &index) == 0 && index == 0);
    return 0;''', more)

    def test_wait_for_an_event_that_never_comes(self):
        """Its notification is asked a number of times, and then the wait is over"""
        for result in self.results('''
    void* never;
    size index;
    boot->event(ON_WAIT, CALLBACK, note, 0, &never);
    boot->wait(1, &never, &index);
    return 0;''', EVENTS):
            self.assertEqual((result.ending.kind, len(result.notifications)), ('waits', 1000))

    def test_wait_into_a_chain(self):
        """A wait on a long list whose notification starts an endless chain goes on one event after another, and the run
        ends with the limit, not with the calls of the wait nested as deep as the list is long"""
        more = EVENTS + ('static void* two; static void wake(void* event, void* context) '
                         '{ (void)event; (void)context; the_system->boot->signal(two); }')
        for result in self.results('''
    void* one = 0, *many[1300]; size index;
    the_system = system;
    CHECK(boot->event(ON_SIGNAL, CALLBACK, signal, 0, &two) == 0);
    CHECK(boot->event(ON_WAIT, CALLBACK, wake, 0, &one) == 0);
    for (int i = 0; i < 1300; i++) many[i] = one;
    boot->wait(1300, many, &index);
    return 0;''', more):
            self.assertEqual(result.ending.kind, 'limit')

    def test_wrong_events(self):
        self.check('''
    void* one;
    CHECK(boot->event(ON_SIGNAL, CALLBACK, 0, 0, &one) == ERROR(INVALID));
    CHECK(boot->event(ON_SIGNAL, APPLICATION, note, 0, &one) == ERROR(INVALID));
    CHECK(boot->event(ON_SIGNAL | ON_WAIT, CALLBACK, note, 0, &one) == ERROR(INVALID));
    CHECK(boot->event(0x1000, CALLBACK, note, 0, &one) == ERROR(INVALID));
    CHECK(boot->event(0, 0, 0, 0, 0) == ERROR(INVALID));
    CHECK(boot->event_ex(ON_EXIT_BOOT, CALLBACK, note, 0, &READY, &one) == ERROR(INVALID));
    CHECK(boot->signal((void*)5) == ERROR(INVALID) && boot->close_event((void*)5) == ERROR(INVALID));
    CHECK(boot->event(ON_SIGNAL, CALLBACK, note, 0, &one) == 0 && boot->check(one) == ERROR(INVALID));
    CHECK(boot->close_event(one) == 0 && boot->signal(one) == ERROR(INVALID));
    return 0;''', EVENTS)

    def test_closed_event(self):
        """It isn't notified any more, also if that was due"""
        self.check('''
    void* one;
    boot->event(ON_SIGNAL, CALLBACK, note, 0, &one);
    boot->raise_tpl(HIGH);
    boot->signal(one);
    boot->close_event(one);
    boot->restore_tpl(APPLICATION);
    CHECK(count == 0);
    return 0;''', EVENTS)

    def test_group(self):
        """A signal for one is a signal for all"""
        self.check('''
    void *one, *two, *three;
    boot->event_ex(ON_SIGNAL, CALLBACK, note, (void*)1, &ONE, &one);
    boot->event_ex(ON_SIGNAL, NOTIFY, note, (void*)2, &ONE, &two);
    boot->event_ex(ON_SIGNAL, NOTIFY, note, (void*)3, &TWO, &three);
    CHECK(boot->signal(one) == 0 && count == 2 && order[0] == 2 && order[1] == 1);
    return 0;''', EVENTS)

    def test_levels(self):
        """Another level than the one that a notification began with is over with it"""
        more = EVENTS + 'static void raise(void* event, void* c)\n' \
                        '{ (void)event; (void)c; the_system->boot->raise_tpl(HIGH); }'
        self.check('''
    void* one;
    the_system = system;
    boot->event(ON_SIGNAL, CALLBACK, raise, 0, &one);
    boot->signal(one);
    CHECK(boot->raise_tpl(HIGH) == APPLICATION);
    return 0;''', more)


class Protocols(drivers.Drivers):
    MORE = EVENTS + '''
static void* registration;
static void* found[4];
static void take(void* event, void* context)
{
    (void)event; (void)context;
    void* it;
    while (the_system->boot->locate(&ONE, registration, &it) == 0)
        found[count++] = it;
}
static int first, second;'''

    def test_later_protocol(self):
        for result in self.check('''
    void *event, *handle = 0, *other = 0, *third = 0;
    size bytes = sizeof(third);
    the_system = system;
    boot->install(&handle, &ONE, 0, &first);
    boot->event(ON_SIGNAL, CALLBACK, take, 0, &event);
    CHECK(boot->notify(&ONE, event, &registration) == 0 && registration && count == 0);
    boot->install(&other, &ONE, 0, &second);
    CHECK(count == 1 && found[0] == &second);
    boot->reinstall(other, &ONE, &second, &first);
    CHECK(count == 2 && found[1] == &first);
    boot->close_event(event);
    boot->event(ON_SIGNAL, CALLBACK, note, 0, &event);
    boot->notify(&ONE, event, &registration);
    boot->install(&third, &ONE, 0, &second);
    CHECK(boot->handles(BY_NOTIFY, 0, registration, &bytes, &other) == 0 && other == third);
    CHECK(boot->handles(BY_NOTIFY, 0, registration, &bytes, &other) == ERROR(NOT_FOUND));
    CHECK(boot->notify(0, event, &registration) == ERROR(INVALID));
    CHECK(boot->notify(&ONE, 0, &registration) == ERROR(INVALID));
    return 0;''', self.MORE):
            self.assertEqual([(name, ending[:2]) for name, ending in result.notifications],
                             [(ONE, ('returned', 0))] * 3)
            self.assertEqual(result.waits_for, [])

    def test_present_protocol(self):
        """As drivers do it: they signal the event themselves once, and look for the protocol without a registration"""
        for result in self.check('''
    void *event, *handle = 0;
    boot->install(&handle, &ONE, 0, &first);
    boot->event(ON_SIGNAL, CALLBACK, note, 0, &event);
    boot->notify(&ONE, event, &registration);
    CHECK(boot->signal(event) == 0 && count == 1);
    return 0;''', self.MORE):
            self.assertEqual([name for name, _ in result.notifications], ['SignalEvent'])
            self.assertEqual(result.waits_for, [])


class After(drivers.Drivers):
    """What the emulator signals when the entry is over"""
    BODY = '''
    void* event;
    boot->event_ex(ON_SIGNAL, CALLBACK, note, 0, &READY, &event);
    boot->event_ex(ON_SIGNAL, CALLBACK, note, 0, &END_OF_DXE, &event);
    boot->event(ON_EXIT_BOOT, CALLBACK, note, 0, &event);
    boot->event_ex(ON_SIGNAL, CALLBACK, note, 0, &THREE, &event);
    boot->event(ON_SIGNAL, CALLBACK, note, 0, &event);
    boot->notify(&TWO, event, &event);
    boot->event(TIMER | ON_SIGNAL, CALLBACK, note, 0, &event);
    boot->set_timer(event, PERIODIC, 100);
    return 0;'''

    def test_none(self):
        for result in self.check(self.BODY, EVENTS):
            self.assertEqual(result.notifications, [])
            self.assertEqual(result.waits_for,
                             ['ready-to-boot', 'end-of-dxe', 'exit-boot-services', THREE, TWO, 'timer'])

    def test_some(self):
        for result in self.check(self.BODY, EVENTS, events=('end-of-dxe', 'ready-to-boot')):
            self.assertEqual([name for name, _ in result.notifications], ['end-of-dxe', 'ready-to-boot'])
            self.assertEqual(result.waits_for, ['exit-boot-services', THREE, TWO, 'timer'])

    def test_ready_to_lock(self):
        """This one is a protocol, but drivers wait for it like for an event"""
        body = '''
    static const Guid LOCK = { 0x60FF8964, 0xE906, 0x41D0, { 0xAF, 0xED, 0xF2, 0x41, 0xE9, 0x74, 0xE0, 0x8E } };
    void *event = 0, *key = 0;
    return boot->event(ON_SIGNAL, CALLBACK, on_event, 0, &event) || boot->notify(&LOCK, event, &key);'''
        more = EVENTS + 'static void on_event(void* event, void* context) { }'
        for result in self.check(body, more, events=('ready-to-lock',)):
            self.assertEqual(([name for name, _ in result.notifications], result.waits_for), (['ready-to-lock'], []))
        for result in self.check(body, more):
            self.assertEqual((result.notifications, result.waits_for), ([], ['ready-to-lock']))

    def test_own_group(self):
        for result in self.check(self.BODY, EVENTS, events=(THREE,)):
            self.assertEqual([name for name, _ in result.notifications], [THREE])

    def test_fault(self):
        """The ending is that of the last thing that ran"""
        more = EVENTS + 'static void bad(void* event, void* c)\n' \
                        '{ (void)event; (void)c; *(volatile int*)8 = 1; }'
        for result in self.results('''
    void* event;
    return boot->event_ex(ON_SIGNAL, CALLBACK, bad, 0, &READY, &event);''', more, events=('ready-to-boot',)):
            self.assertEqual(result.ending.kind, 'fault')
            self.assertEqual([(name, ending.kind) for name, ending in result.notifications],
                             [('ready-to-boot', 'fault')])

    def of_the_module(self, body, event, kind):
        for result in self.results(body, EVENTS, events=(event,)):
            self.assertEqual((report.exit_code(result), result.ending.kind), (report.ENDED_OTHERWISE, kind))
            self.assertEqual([(name, ending.kind) for name, ending in result.notifications], [(event, kind)])
            self.assertEqual(result.notifications_before, [])

    def test_notification_in_pool_memory_is_the_modules(self):
        """A function that the module copied to memory lies in no driver, and what it does is still the module's"""
        self.of_the_module('''
    void* event;
    u8* code;
    CHECK(boot->pool(DATA, 16, (void**)&code) == 0);
    code[0] = 0x0F;
    code[1] = 0x0B;
    return boot->event_ex(ON_SIGNAL, CALLBACK, (Notify)(size)code, 0, &READY, &event);''', 'ready-to-boot', 'fault')

    def test_notification_at_an_address_with_no_code(self):
        self.of_the_module('void* event; return boot->event_ex(ON_SIGNAL, CALLBACK, (Notify)(size)0x12345678, 0, '
                           '&END_OF_DXE, &event);', 'end-of-dxe', 'fault')

    def test_unknown_event(self):
        with self.assertRaises(ValueError):
            self.results('return 0;', events=('noon',))


class Groups(unittest.TestCase):
    def test_guid_in_any_case(self):
        """A group is named by its GUID in capitals, whichever case the user wrote it in"""
        self.assertEqual(events.groups('60ff8964-e906-41d0-afed-f241e974e08e'), (events.READY_TO_LOCK,))
        self.assertEqual(events.groups(events.READY_TO_LOCK), (events.READY_TO_LOCK,))
        self.assertEqual(events.groups('ready-to-lock'), (events.READY_TO_LOCK,))
        with self.assertRaises(ValueError):
            events.groups('ready-to-lok')


if __name__ == '__main__':
    unittest.main()
