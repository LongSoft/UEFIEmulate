# SPDX-License-Identifier: BSD-2-Clause
"""Which protocols are on which handles, and who has them open"""
import collections

BY_HANDLE, GET, TEST, BY_CHILD, BY_DRIVER, EXCLUSIVE = 1, 2, 4, 8, 16, 32
LEGAL = (BY_HANDLE, GET, TEST, BY_CHILD, BY_DRIVER, EXCLUSIVE, BY_DRIVER | EXCLUSIVE)
HOLDING = BY_CHILD | BY_DRIVER | EXCLUSIVE  # A protocol that is open like this can't be taken away


class Interface:
    """One protocol on one handle. The owner is the driver that installed it, or None for the emulator"""
    def __init__(self, handle, guid, address, owner):
        self.handle, self.guid, self.address, self.owner = handle, guid, address, owner
        self.opens = collections.OrderedDict()  # {(agent, controller, attributes): how often}
        self.listed_in = None  # The list of installed protocols that has it


class Handles:
    def __init__(self):
        self._handles = {}  # {handle: {GUID: Interface}}. Each kind of order here is that of the installing
        self._guids = collections.defaultdict(list)
        self.count = 0  # Of the interfaces

    def __contains__(self, handle):
        return handle in self._handles

    def all(self):
        return list(self._handles)

    def on(self, handle):
        """All interfaces of a handle"""
        return list(self._handles.get(handle, {}).values())

    def get(self, handle, guid):
        """The Interface, or None"""
        return self._handles.get(handle, {}).get(guid)

    def of(self, guid):
        """The Interfaces that this protocol has"""
        return list(self._guids[guid]) if guid in self._guids else []

    def add(self, handle, guid, address, owner):
        one = Interface(handle, guid, address, owner)
        self._handles.setdefault(handle, {})[guid] = one
        self._guids[guid].append(one)
        self.count += 1
        return one

    def remove(self, interface):
        """The handle goes with its last protocol"""
        self._guids[interface.guid].remove(interface)
        self.count -= 1
        del self._handles[interface.handle][interface.guid]
        if not self._handles[interface.handle]:
            del self._handles[interface.handle]
