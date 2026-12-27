/* SPDX-License-Identifier: BSD-2-Clause */
/* What the tests' SMM drivers know of the PI specification, by its volume 4 */
typedef size (*Handler)(void* handle, const void* context, void* buffer, size* bytes);
typedef size (*Told)(const Guid* guid, void* interface, void* handle);
typedef size (*Access)(const void* self, size width, u64 address, size count, void* buffer);
typedef struct { Access read, write; } Accesses;

typedef struct Smm {
    Header header;
    u16* vendor;
    u32 revision;
    size (*table)(const struct Smm* smm, const Guid* guid, void* table, size bytes);
    Accesses memory, ports;
    size (*pool)(u32 kind, size bytes, void** result);
    size (*free_pool)(void* buffer);
    size (*pages)(u32 how, u32 kind, size count, u64* address);
    size (*free_pages)(u64 address, size count);
    size (*start_processor)(void* function, size number, void* argument);
    size processor, processors;
    size* state_sizes;
    void** states;
    size table_count;
    Table* tables;
    size (*install)(void** handle, const Guid* guid, u32 kind, void* interface);
    size (*uninstall)(void* handle, const Guid* guid, void* interface);
    size (*get)(void* handle, const Guid* guid, void** interface);
    size (*notify)(const Guid* guid, Told function, void** registration);
    size (*handles)(u32 how, const Guid* guid, void* key, size* bytes, void** handles);
    size (*locate)(const Guid* guid, void* registration, void** interface);
    size (*manage)(const Guid* kind, const void* context, void* buffer, size* bytes);
    size (*handler)(Handler function, const Guid* kind, void** handle);
    size (*remove_handler)(void* handle);
} Smm;

typedef struct Base {
    size (*in_smm)(struct Base* self, u8* result);
    size (*table)(struct Base* self, Smm** result);
} Base;

/* What a driver registers with, for all kinds of SMIs */
typedef struct Source {
    size (*add)(const struct Source* self, Handler function, void* context, void** handle);
    size (*remove)(const struct Source* self, void* handle);
    size more;
} Source;

#define IN_SMM(p) ((size)(p) >= 0x20000000 && (size)(p) < 0x21000000)

static const Guid SMM_BASE = { 0xF4CCBFB7, 0xF6E0, 0x47FD, { 0x9D, 0xD4, 0x10, 0xA8, 0xF1, 0x50, 0xC1, 0x91 } };
static const Guid SOFTWARE = { 0x18A3C6DC, 0x5EEA, 0x48C8, { 0xA1, 0xC1, 0xB5, 0x33, 0x89, 0xF9, 0x89, 0x99 } };
static const Guid SLEEP = { 0x456D2859, 0xA84B, 0x4E47, { 0xA2, 0xEE, 0x32, 0x76, 0xD8, 0x86, 0x99, 0x7D } };
static const Guid TIMER = { 0x4CEC368E, 0x8E8E, 0x4D71, { 0x8B, 0xE1, 0x95, 0x8C, 0x45, 0xFC, 0x8A, 0x53 } };
static const Guid USB = { 0xEE9B8D90, 0xC5A6, 0x40A2, { 0xBD, 0xE2, 0x52, 0x55, 0x8D, 0x33, 0xCC, 0xA1 } };
static const Guid GPI = { 0x25566B03, 0xB577, 0x4CBF, { 0x95, 0x8C, 0xED, 0x66, 0x3E, 0xA2, 0x43, 0x80 } };
static const Guid STANDBY = { 0x7300C4A1, 0x43F2, 0x4017, { 0xA5, 0x1B, 0xC8, 0x1A, 0x7F, 0x40, 0x58, 0x5B } };
static const Guid POWER = { 0x1B1183FA, 0x1823, 0x46A7, { 0x88, 0x72, 0x9C, 0x57, 0x87, 0x55, 0x40, 0x9D } };
static const Guid IO_TRAP = { 0x58DC368D, 0x7BFA, 0x4E77, { 0xAB, 0xBC, 0x0E, 0x29, 0x41, 0x8D, 0xF9, 0x30 } };
static const Guid READY_TO_LOCK = { 0x47B7FA8C, 0xF4BD, 0x4AF6, { 0x82, 0x00, 0x33, 0x30, 0x86, 0xF0, 0xD2, 0xC8 } };
static const Guid END_OF_DXE = { 0x24E70042, 0xD5C5, 0x4260, { 0x8C, 0x39, 0x0A, 0xD3, 0xAA, 0x32, 0xE9, 0x3D } };
static const Guid READY_TO_BOOT = { 0x7CE88FB3, 0x4BD7, 0x4679, { 0x87, 0xA8, 0xA8, 0xD8, 0xDE, 0xE5, 0x0D, 0x2B } };

/* The table, or 0 if this isn't SMM */
static Smm* smm_table(System* system)
{
    Base* base = 0;
    Smm* smm = 0;
    return !system->boot->locate(&SMM_BASE, 0, (void**)&base) && !base->table(base, &smm) ? smm : 0;
}
