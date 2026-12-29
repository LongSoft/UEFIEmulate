# SPDX-License-Identifier: BSD-2-Clause
"""The runtime services: variables, the time and resets"""
import struct
import uuid

from uefiemulate.phase import (INVALID_PARAMETER, NOT_FOUND, OUT_OF_RESOURCES, SECURITY_VIOLATION, SUCCESS, UNSUPPORTED,
                               KeptOnce, Service)

# Attributes of a variable
AT_BOOT, AT_RUNTIME, COUNTED, SIGNED, APPEND, NEWLY_SIGNED = 0x02, 0x04, 0x10, 0x20, 0x40, 0x80
TIME_SIZE, MIN_CERTIFICATE = 16, 24  # In front of the data of a signed variable
STORAGE, LARGEST_VARIABLE, VARIABLE_HEADER = 0x40000, 0x10000, 60
MOST_LETTERS, TEXT = 1024, 'utf-16-le'  # Of a name
# When it is, always: 2020-01-01, noon, in no time zone. A clock shows whole seconds
NOW = struct.pack('<H6BIh2B', 2020, 1, 1, 12, 0, 0, 0, 0, 0x7FF, 0, 0)
CLOCK = struct.pack('<2IB', 1, 50000000, 0)
READ, MISSING, WRITTEN, DELETED = 'read', 'missing', 'written', 'deleted'


def _bytes_of(name):
    return name.encode(TEXT, 'surrogatepass')


def _size_of(name, data):
    """What a variable takes of the storage, with its header and its name"""
    return VARIABLE_HEADER + len(_bytes_of(name)) + len(data)


class Runtime:
    """The part of a phase that has these services"""
    def _start_runtime(self):
        self.variables = {key: (attributes, bytes(data)) for key, (attributes, data) in self.options.variables.items()}

    def _text(self, address):
        """The text up to a 0, which gets lost if nothing ends it. One letter more than a name can have is enough to see
        that it is too long. Half of a pair stays, so two names never become the same"""
        found = b''
        while len(found) <= 2 * MOST_LETTERS:
            letter = self.machine.read(address + len(found), 2)
            if letter == b'\0\0':
                break
            found += letter
        return found.decode(TEXT, 'surrogatepass')

    def _note_variable(self, key, what):
        if self._is_listed('variables', (*key, what), self._who_asks()):
            self.variable_uses.append((*key, what))

    def _get_variable(self, name, guid, attributes, size, result):
        if not name or not guid or not size:
            return self._error(INVALID_PARAMETER)
        key = self._guid(guid), self._text(name)
        if key not in self.variables:
            self._note_variable(key, MISSING)
            return self._error(NOT_FOUND)
        self._note_variable(key, READ)
        if attributes:
            self.machine.put(attributes, self.variables[key][0], 4)
        return self._fill(size, result, self.variables[key][1])

    def _get_next_variable(self, size, name, guid):
        if not size or not name or not guid:
            return self._error(INVALID_PARAMETER)
        keys, last, number = list(self.variables), self._text(name), 0
        if last:
            key = self._guid(guid), last
            if key not in self.variables:
                return self._error(INVALID_PARAMETER)
            number = keys.index(key) + 1
        if number == len(keys):
            return self._error(NOT_FOUND)
        next_guid, next_name = keys[number]
        status = self._fill(size, name, _bytes_of(next_name) + b'\0\0')
        if status == SUCCESS:
            self.machine.write(guid, uuid.UUID(next_guid).bytes_le)
        return status

    def _set_variable(self, name, guid, attributes, size, address):
        key = (self._guid(guid), self._text(name)) if name and guid else ('', '')
        is_name = 0 < len(_bytes_of(key[1])) <= 2 * MOST_LETTERS
        if not is_name or attributes & AT_RUNTIME and not attributes & AT_BOOT or size and not address or (
                _size_of(key[1], b'') + size > LARGEST_VARIABLE):
            return self._error(INVALID_PARAMETER)
        if attributes & (COUNTED | NEWLY_SIGNED):
            return self._error(UNSUPPORTED)
        data, has_old = self.machine.read(address, size) if size else b'', key in self.variables
        if attributes & SIGNED:
            self.machine.make_up('signature of a variable')
            start = TIME_SIZE + int.from_bytes(data[TIME_SIZE:TIME_SIZE + 4], 'little')
            if not TIME_SIZE + MIN_CERTIFICATE <= start <= len(data):
                return self._error(SECURITY_VIOLATION)
            data = data[start:]
        is_more, attributes = attributes & APPEND, attributes & ~APPEND
        if not attributes & AT_BOOT or not data and not is_more:
            self._note_variable(key, DELETED if has_old else MISSING)
            return SUCCESS if self.variables.pop(key, None) else self._error(NOT_FOUND)
        old_attributes, old = self.variables.get(key, (attributes, b''))
        if attributes != old_attributes:
            return self._error(INVALID_PARAMETER)
        if not data:  # Nothing to append
            self._note_variable(key, READ if has_old else MISSING)
            return SUCCESS
        new = old + data if is_more else data
        if self._is_too_big(key, new):
            return self._error(OUT_OF_RESOURCES)
        self._note_variable(key, WRITTEN)
        self.variables[key] = attributes, new
        return SUCCESS

    def _is_too_big(self, key, data):
        """Whether a variable would be larger than the largest one, or the storage would be full with it"""
        size = _size_of(key[1], data)
        others = sum(_size_of(name, value) for (guid, name), (_, value) in self.variables.items()
                     if (guid, name) != key)
        return size > LARGEST_VARIABLE or others + size > STORAGE

    def _variable_room(self, _attributes, storage, left, largest):
        used = sum(_size_of(name, data) for (_, name), (_, data) in self.variables.items())
        for pointer, value in ((storage, STORAGE), (left, max(0, STORAGE - used)), (largest, LARGEST_VARIABLE)):
            self.machine.put(pointer, value, 8)
        return SUCCESS

    def _get_time(self, result, clock):
        if not result:
            return self._error(INVALID_PARAMETER)
        self.machine.make_up('the time')
        self.machine.write(result, NOW)
        if clock:
            self.machine.write(clock, CLOCK)
        return SUCCESS

    def _count_high(self, result):
        if not result:
            return self._error(INVALID_PARAMETER)
        self.machine.put(result, 1, 4)
        return SUCCESS


def services(reset):
    """In their order. reset is what a phase does if a module asks for one"""
    return (
        Service('GetTime', 'nn', Runtime._get_time), Service('SetTime', 'n', lambda *_: SUCCESS),
        Service('GetWakeupTime'), Service('SetWakeupTime'), Service('SetVirtualAddressMap'), Service('ConvertPointer'),
        Service('GetVariable', 'nnnnn', Runtime._get_variable),
        Service('GetNextVariableName', 'nnn', Runtime._get_next_variable),
        Service('SetVariable', 'nn4nn', Runtime._set_variable),
        Service('GetNextHighMonotonicCount', 'n', Runtime._count_high), Service('ResetSystem', '4nnn', reset),
        Service('UpdateCapsule'), Service('QueryCapsuleCapabilities'),
        Service('QueryVariableInfo', '4nnn', Runtime._variable_room))
