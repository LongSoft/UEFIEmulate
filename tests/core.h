// SPDX-License-Identifier: BSD-2-Clause
// A small PEI core, which starts the modules of the volume that it is told of. It belongs behind pei.h
#define FAILED     ((size)1 << (sizeof(size) * 8 - 1))
#define MISSING    (FAILED | 14)
#define PHIT_SIZE  0x38
#define MODULE     6
#define TERSE      0x12
#ifndef KNOWS_ITSELF
#define KNOWS_ITSELF 1  // Whether it knows the volume that it is in before a module tells of that
#endif
typedef struct {
    const Table* pointer;
    u8* hobs;
    u8* hobs_end;
    u64 memory;
    u32 count;
    const u8* volumes[2];
    const Descriptor* notified;
    Table table;
} Core;
typedef struct {
    u16 size_of_it;
    size volume, volume_size, ram, ram_size, pei_ram, pei_ram_size, stack, stack_size;
} Handoff;

static void copy(void* target, const void* source, size count)
{
    for (size i = 0; i < count; i++)
        ((volatile u8*)target)[i] = ((const u8*)source)[i];
}
static void end_hobs(Core* core)
{
    static const u16 end[] = { 0xFFFF, 8, 0, 0 };
    copy(core->hobs_end, end, sizeof(end));
}
static size get_boot_mode(Pei pei, u32* mode) { *mode = *(u32*)(((Core*)pei)->hobs + 12); return 0; }
static size set_boot_mode(Pei pei, u32 mode) { *(u32*)(((Core*)pei)->hobs + 12) = mode; return 0; }
static size get_hobs(Pei pei, void** list) { *list = ((Core*)pei)->hobs; return 0; }
static size create_hob(Pei pei, u16 kind, u16 count, void** result)
{
    Core* core = (Core*)pei;
    u8* hob = core->hobs_end;
    *(u16*)hob = kind; *(u16*)(hob + 2) = count; *(u32*)(hob + 4) = 0;
    *result = hob;
    core->hobs_end += count;
    end_hobs(core);
    return 0;
}
static size install_memory(Pei pei, u64 start, u64 count)
{
    (void)count;
    ((Core*)pei)->memory = start;
    return 0;
}
static size next_volume(Pei pei, size number, const u8** volume)
{
    const u8* found = number < 2 ? ((Core*)pei)->volumes[number] : 0;
    *volume = found;
    return found ? 0 : MISSING;
}
static size install(Pei pei, const Descriptor* descriptor)
{
    static const Guid volume = { 0x49EDB1C1, 0xBF21, 0x4761, { 0xBB, 0x12, 0xEB, 0, 0x31, 0xAA, 0xBB, 0x39 } };
    const u8* ppi = descriptor->what;
    if (descriptor->flags != (PPI | LAST) || !same(descriptor->guid, &volume, sizeof(volume)))
        return MISSING;
    const u8* start = *(const u8* const*)(ppi + 16);
    if (!same(ppi, start + 16, 16) || *(const u32*)(ppi + 16 + sizeof(size)) != *(const u32*)(start + 32))
        return MISSING;
    ((Core*)pei)->volumes[1] = start;
    post(0xF1);
    return 0;
}
static size notify(Pei pei, const Descriptor* descriptor) { ((Core*)pei)->notified = descriptor; return 0; }
static size no_ppi(Pei pei, const Guid* guid, size number, Descriptor** descriptor, void** ppi)
{
    (void)pei; (void)guid; (void)number; (void)descriptor; (void)ppi;
    return MISSING;
}

// The entry of a TE file that lies at this address, although it was made for another one
static size start_of(const u8* terse) { return (size)terse + *(const u32*)(terse + 8) - *(const u16*)(terse + 6) + 40; }

size entry(const u8* handoff, Pei ppis)
{
    static const u32 first[] = { 1 | PHIT_SIZE << 16, 0, 9, 0 };
    Core core;
    const u8* volume = (const u8*)HANDOFF_VOLUME;
    u8 in_memory = 0;
    (void)ppis; (void)same; (void)ONE; (void)TWO; (void)THREE;
    copy(&core.table.signature, "PEI SERV", 8);
    core.pointer = &core.table;
    core.table.get_boot_mode = get_boot_mode; core.table.set_boot_mode = set_boot_mode;
    core.table.get_hobs = get_hobs; core.table.create_hob = create_hob;
    core.table.install_memory = install_memory; core.table.locate = no_ppi;
    core.table.next_volume = next_volume; core.table.install = install;
    core.table.notify = notify; core.notified = 0;
    core.volumes[0] = KNOWS_ITSELF ? volume : volume + 0x1000; core.volumes[1] = 0;
    core.memory = 0; core.count = 0;
    core.hobs = (u8*)HANDOFF_RAM;
    copy(core.hobs, first, sizeof(first));
    core.hobs_end = core.hobs + PHIT_SIZE;
    end_hobs(&core);
    for (const u8* file = volume + 0x48; file[0x12] != 0xFF;) {
        size count = file[0x14] | file[0x15] << 8 | (size)file[0x16] << 16;
        const u8* section = file + 24;
        if (file[0x12] == MODULE && section[3] == TERSE) {
            size count_of_section = section[0] | section[1] << 8 | (size)section[2] << 16;
            size start = start_of(section + 4);
            if (in_memory) { // A module of its own place there, with nothing behind it that knows where it is
                u8* place = (u8*)(size)core.memory + 0x100000 * ++core.count;
                copy(place, section + 4, count_of_section - 4);
                start = start_of(place);
            }
            ((size (*)(const u8*, Pei))start)(file, &core.pointer);
        }
        if (core.memory && !in_memory) {
            if (core.volumes[!KNOWS_ITSELF] != volume)
                ((void (*)(void))(size)0xB9)(); // It has to find itself for its copy in memory
            in_memory = 1;
            copy((u8*)(size)core.memory + 0x1000, core.hobs, (size)(core.hobs_end - core.hobs));
            core.hobs_end = (u8*)(size)core.memory + 0x1000 + (core.hobs_end - core.hobs);
            core.hobs = (u8*)(size)core.memory + 0x1000;
            end_hobs(&core);
        }
        file = volume + ((size)(file - volume) + count + 7) / 8 * 8;
    }
    if (core.notified)
        ((Notified)core.notified->what)(&core.pointer, (Descriptor*)core.notified, 0);
    post(0xDD); // Nothing is left to start
    for (;;)
        __asm__ volatile("pause");
}
