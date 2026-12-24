// SPDX-License-Identifier: BSD-2-Clause
// The part of the PEI services that the test modules use, by its places in the table
typedef struct { u32 a; u16 b, c; u8 d[8]; } Guid;
typedef struct { size flags; const Guid* guid; void* what; } Descriptor;
typedef struct Table Table;
typedef const Table** Pei;
typedef size (*Notified)(Pei, Descriptor*, void*);
#define LAST     0x80000000u
#define PPI      0x10
#define CALLBACK 0x20
#define DISPATCH 0x40
struct Table {
    u64 signature;
    u32 revision, header_size, sum, reserved;
    size (*install)(Pei, const Descriptor*);
    size (*reinstall)(Pei, const Descriptor*, const Descriptor*);
    size (*locate)(Pei, const Guid*, size, Descriptor**, void**);
    size (*notify)(Pei, const Descriptor*);
    size (*get_boot_mode)(Pei, u32*);
    size (*set_boot_mode)(Pei, u32);
    size (*get_hobs)(Pei, void**);
    size (*create_hob)(Pei, u16, u16, void**);
    size (*next_volume)(Pei, size, const u8**);
    size (*next_file)(Pei, u8, const u8*, const u8**);
    size (*section)(Pei, u8, const u8*, const void**);
    size (*install_memory)(Pei, u64, u64);
    size (*pages)(Pei, u32, size, u64*);
    size (*pool)(Pei, size, void**);
    void (*copy)(void*, const void*, size);
    void (*set)(void*, size, u8);
    size (*report)(Pei, u32, u32, u32, const Guid*, const void*);
    size (*reset)(Pei);
    void* cpu_io;
    void* pci;
    size (*file_by_name)(const Guid*, const u8*, const u8**);
    size (*file_info)(const u8*, void*);
    size (*volume_info)(const u8*, void*);
    size (*shadow)(const u8*);
};
static const Guid ONE = { 0x11110000, 0, 0x4000, { 0x80 } }, TWO = { 0x22220000, 0, 0x4000, { 0x80 } };
static const Guid THREE = { 0x33330000, 0, 0x4000, { 0x80 } };
size entry(const u8* file, Pei pei);
static void post(u8 value) { __asm__ volatile("outb %0, $0x80" : : "a"(value)); }
static inline int same(const void* left, const void* right, size count)
{
    for (size i = 0; i < count; i++) {
        if (((const u8*)left)[i] != ((const u8*)right)[i])
            return 0;
    }
    return 1;
}
