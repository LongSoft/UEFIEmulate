# SPDX-License-Identifier: BSD-2-Clause
"""The rules for the items of a tree in UTEF: where they lie, and what follows from that"""
import collections
import hashlib
import os
import stat

from uefiemulate.utef_fields import MOST_FILE_BYTES
from uefiemulate.utef_lines import Refused


OTHER_SIZE = 'the data file has another size'


def size_of(item):
    """How many bytes an item has, with all of its parts"""
    return item['header'] + item['body'] + item.get('tail', 0)


def place_of(line):
    """((offset, size), ...)"""
    return tuple((one['at'], one['size']) for one in line['place'])


def check(start, lines, data):
    """Raises Refused. Returns the content of the data file, or None if the stream names none. `data` is that content,
    the path of the file, or None if there is none"""
    content = _data(start, data)
    items = Items(start)
    for line in lines:
        if line['kind'] == 'item':
            items.add(line)
        elif 'item' in line and items.exact(line['item']) is None:
            raise Refused('a message is about an item that is not there, or stands before it')
    items.finish()
    return content


def check_problem(start, data):
    """As check() does it, for a tree without items because of a problem"""
    if 'data' in start and start['data']['size'] != start['image']['size']:
        raise Refused(OTHER_SIZE)
    return _data(start, data)


def _content_of_file(path, size):
    """It is opened without waiting for one who writes into it, as it can be a pipe. Only its declared size is read"""
    try:
        file = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
        try:
            about = os.fstat(file)
            if not stat.S_ISREG(about.st_mode):
                raise Refused('the data file is no regular file')
            if about.st_size != size:
                raise Refused(OTHER_SIZE)
            with open(file, 'rb', closefd=False) as f:
                return f.read(size)
        finally:
            os.close(file)
    except OSError as error:
        raise Refused('the data file %s: %s' % (path, error.strerror)) from None


def _data(start, data):
    if 'data' not in start:
        return None
    size, image_size = start['data']['size'], start['image']['size']
    if data is None:
        raise Refused('its data file is missing')
    if isinstance(data, str):
        data = _content_of_file(data, size)
    if len(data) != size:
        raise Refused(OTHER_SIZE)
    if hashlib.sha256(data).hexdigest() != start['data']['sha256']:
        raise Refused('the data file has another hash')
    if hashlib.sha256(memoryview(data)[:image_size]).hexdigest() != start['image']['sha256']:
        raise Refused('the data file does not begin with the image')
    return data


class Items:
    """Takes the items in their order. An `inner` is what the items in an item lie in if that isn't its body, and a
    space is such an inner, by the path of its item, or '' for the image"""
    def __init__(self, start):
        self.image_size, self.data_size = start['image']['size'], start.get('data', {}).get('size')
        self.items = {}  # By their paths
        self.spaces = {}  # {path of an item: the space that it lies in}
        self.rows = collections.Counter()  # {path: how many items lie in it}
        self.ends = {}  # {path: where the last item in it begins, and where it ends}
        self.known = {}  # {(place, type): item}
        self.unpacked = set()  # The places of the items with an inner
        self.next_inner = self.image_size
        self.joined, self.rests = [], []  # The two parts of the items whose data goes on at another place

    def add(self, item):
        path = item['path']
        try:
            if self.items:
                self._add_inside(item, path)
            else:
                self._add_root(item)
            self._add_anywhere(item, path)
        except Refused as error:
            raise Refused('the item %s %s' % (path[:80], error)) from None

    def _add_root(self, item):
        if item['path'] != '0' or item['at'] or size_of(item) != self.image_size:
            raise Refused('is the first one, and not the whole image')
        if any(name in item for name in ('packing', 'inner', 'alignment', 'continues')):
            raise Refused('is the whole image, and has a field that this one never has')
        if place_of(item) != ((0, self.image_size),):
            raise Refused('has another place than its bytes')
        self.spaces['0'] = ''

    def _add_inside(self, item, path):
        above, _, row = path.rpartition('.')
        around = self.items.get(above)
        if around is None or int(row) != self.rows[above]:
            raise Refused('is out of order')
        self.rows[above] += 1
        if 'continues' in around:
            raise Refused('lies in one that has no items')
        if 'inner' in around:
            first, room = around['inner']['at'], around['inner']['size']
        else:
            first, room = around['at'] + around['header'], around['body']
        at, end = item['at'], item['at'] + size_of(item) + item.get('alignment', 0)
        if at < first or end > first + room:
            raise Refused('does not lie in the one around it')
        before, before_end = self.ends.get(above, (-1, 0))
        if at <= before or at < before_end:
            raise Refused('lies over the one before it, or in front of it')
        self.ends[above] = at, end
        self.spaces[path] = space = above if 'inner' in around else self.spaces[above]
        outer, base = (place_of(self.items[space]), self.items[space]['inner']['at']) if space else ((), 0)
        if place_of(item) != (*outer, (at - base, size_of(item))):
            raise Refused('has another place than its bytes')

    def _add_anywhere(self, item, path):
        place, space = place_of(item), self.spaces[path]
        if (place, item['type']) in self.known:
            raise Refused('has the place and the type of another one')
        self._check_ranges(item, space)
        if 'inner' in item:
            self._check_inner(item, place)
        is_joined = 'inner' in item and 'packing' not in item
        if (is_joined or 'continues' in item) and space:
            raise Refused('has its data in two places, and lies in unpacked data')
        if is_joined:
            self.joined.append(item)
        if 'continues' in item:
            if item['header'] or any(name in item for name in ('tail', 'alignment', 'inner', 'packing')):
                raise Refused('is the rest of another one, and has a field that no rest has')
            self.rests.append(item)
        self.items[path] = self.known[place, item['type']] = item

    def _check_ranges(self, item, space):
        """An item in joined data says where in the image its bytes are"""
        is_in_joined = bool(space) and 'packing' not in self.items[space]
        if ('image_ranges' in item) != is_in_joined:
            raise Refused('has image_ranges and is not in joined data, or the other way round')
        end = 0
        first = True
        for one in item.get('image_ranges', ()):
            if one['at'] < end or not first and one['at'] == before:
                raise Refused('has image_ranges that are out of order')
            before, end, first = one['at'], one['at'] + one['size'], False
            if end > self.image_size:
                raise Refused('has image_ranges behind the image')

    def _check_inner(self, item, place):
        if place in self.unpacked:
            raise Refused('has the place of another one that was unpacked too')
        self.unpacked.add(place)
        if item['inner']['at'] != self.next_inner:
            raise Refused('has its data at another place than behind the data before it')
        self.next_inner += item['inner']['size']
        if self.next_inner > (MOST_FILE_BYTES if self.data_size is None else self.data_size):
            raise Refused('has its data behind the end of the data file')

    def exact(self, reference):
        """The item that a line points to, or None"""
        item = self.known.get((place_of(reference), reference['type']))
        return item if item and reference.get('guid') in (None, item.get('guid')) else None

    def finish(self):
        if not self.items:
            raise Refused('it has no items')
        if self.data_size not in (None, self.next_inner):
            raise Refused('the data file goes on behind the data of the last item')
        rests = collections.defaultdict(list)
        for rest in self.rests:
            item = self.exact(rest['continues'])
            if item is None or 'inner' not in item or 'packing' in item or item['type'] != rest['type']:
                raise Refused('the item %s continues no item that goes on elsewhere' % rest['path'])
            rests[item['path']].append(rest)
        for item in self.joined:
            found = rests[item['path']]
            if len(found) != 1 or item['inner']['size'] != size_of(item) + found[0]['body']:
                raise Refused('the data of the item %s goes on in no item, in several, or in one with another size'
                              % item['path'])
