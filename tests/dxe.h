/* SPDX-License-Identifier: BSD-2-Clause */
/* What the tests' DXE drivers know of the UEFI specification, by its chapters 4 and 7 */
typedef struct { u32 a; u16 b, c; u8 d[8]; } Guid;
typedef struct { u64 signature; u32 revision, size, crc, reserved; } Header;
typedef struct { void* handle; void* controller; u32 attributes, count; } Opened;
typedef struct { u32 kind; u64 start, virtual_start, pages, attributes; } Memory;
typedef void (*Notify)(void* event, void* context);

typedef struct {
    Header header;
    size (*raise_tpl)(size level);
    void (*restore_tpl)(size level);
    size (*pages)(u32 how, u32 kind, size count, u64* address);
    size (*free_pages)(u64 address, size count);
    size (*map)(size* bytes, void* map, size* key, size* one, u32* version);
    size (*pool)(u32 kind, size bytes, void** result);
    size (*free_pool)(void* buffer);
    size (*event)(u32 kind, size level, Notify notify, void* context, void** event);
    size (*set_timer)(void* event, u32 how, u64 time);
    size (*wait)(size count, void** events, size* index);
    size (*signal)(void* event);
    size (*close_event)(void* event);
    size (*check)(void* event);
    size (*install)(void** handle, const Guid* guid, u32 kind, void* interface);
    size (*reinstall)(void* handle, const Guid* guid, void* old, void* new);
    size (*uninstall)(void* handle, const Guid* guid, void* interface);
    size (*get)(void* handle, const Guid* guid, void** interface);
    void* reserved;
    size (*notify)(const Guid* guid, void* event, void** registration);
    size (*handles)(u32 how, const Guid* guid, void* key, size* bytes, void** handles);
    size (*device_path)(const Guid* guid, u8** path, void** handle);
    size (*table)(const Guid* guid, void* table);
    size (*load)(u8 policy, void* parent, void* path, void* source, size bytes, void** image);
    size (*start)(void* image, size* bytes, u16** text);
    size (*exit)(void* image, size status, size bytes, u16* text);
    size (*unload)(void* image);
    size (*exit_boot)(void* image, size key);
    size (*count)(u64* result);
    size (*stall)(size microseconds);
    size (*watchdog)(size seconds, u64 code, size bytes, u16* text);
    size (*connect)(void* handle, void** drivers, void* path, u8 is_recursive);
    size (*disconnect)(void* handle, void* driver, void* child);
    size (*open)(void* handle, const Guid* guid, void** interface, void* agent, void* controller, u32 attributes);
    size (*close)(void* handle, const Guid* guid, void* agent, void* controller);
    size (*opened)(void* handle, const Guid* guid, Opened** entries, size* count);
    size (*protocols)(void* handle, Guid*** guids, size* count);
    size (*handle_buffer)(u32 how, const Guid* guid, void* key, size* count, void*** handles);
    size (*locate)(const Guid* guid, void* registration, void** interface);
    size (*install_all)(void** handle, ...);
    size (*uninstall_all)(void* handle, ...);
    size (*crc)(const void* data, size bytes, u32* result);
    void (*copy)(void* target, const void* source, size bytes);
    void (*set)(void* target, size bytes, u8 value);
    size (*event_ex)(u32 kind, size level, Notify notify, const void* context, const Guid* group, void** event);
} Boot;

typedef struct {
    Header header;
    size (*time)(void* time, void* capabilities);
    void* times[3];
    void* addresses[2];
    size (*variable)(const u16* name, const Guid* guid, u32* attributes, size* bytes, void* data);
    size (*next_variable)(size* bytes, u16* name, Guid* guid);
    size (*set_variable)(const u16* name, const Guid* guid, u32 attributes, size bytes, const void* data);
    void* high_count;
    void (*reset)(u32 how, size status, size bytes, void* data);
    void* capsules[2];
    size (*variable_info)(u32 attributes, u64* storage, u64* left, u64* largest);
} Runtime;

typedef struct { Guid guid; void* table; } Table;
typedef struct {
    Header header;
    u16* vendor;
    u32 revision;
    void *in_handle, *in, *out_handle, *out, *error_handle, *error;
    Runtime* runtime;
    Boot* boot;
    size table_count;
    Table* tables;
} System;

typedef struct {
    u32 revision;
    void* parent;
    System* system;
    void* device;
    u8* path;
    void* reserved;
    u32 options_size;
    void* options;
    u8* base;
    u64 bytes;
    u32 code_kind, data_kind;
    size (*unload)(void* image);
} Image;

enum { ANYWHERE, BELOW, AT };
enum { DATA = 4, FREE = 7 };
enum { ALL_HANDLES, BY_NOTIFY, BY_PROTOCOL };
enum { BY_HANDLE = 1, GET = 2, TEST = 4, BY_CHILD = 8, BY_DRIVER = 16, EXCLUSIVE = 32 };
#define ERROR(n) ((size)1 << (sizeof(size) * 8 - 1) | (n))
enum { LOAD = 1, INVALID = 2, UNSUPPORTED = 3, TOO_SMALL = 5, NOT_READY = 6, RESOURCES = 9 };
enum { NOT_FOUND = 14, DENIED = 15, STARTED = 20 };

static const Guid ONE = { 0x11110000, 0, 0x4000, { 0x80 } }, TWO = { 0x22220000, 0, 0x4000, { 0x80 } };
static const Guid THREE = { 0x33330000, 0, 0x4000, { 0x80 } }, FOUR = { 0x44440000, 0, 0x4000, { 0x80 } };
static const Guid IMAGE = { 0x5B1B31A1, 0x9562, 0x11D2, { 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B } };
static const Guid PATH = { 0x09576E91, 0x6D3F, 0x11D2, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B } };

static int same(const void* one, const void* two, size bytes)
{
    const u8 *a = one, *b = two;
    for (size i = 0; i < bytes; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}
