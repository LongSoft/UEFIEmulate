# UEFIEmulate

Runs code of a UEFI firmware on an emulated processor, and tells what it did: a single module, the PEI core, or the SEC
code. It is made for looking into a module without a board, and for asking the code of a firmware what it thinks about a
changed image.

| Command | What it runs |
|---|---|
| `sec` | the [SEC code](#the-sec-code) of an image: all that the processor runs from its reset to the start of the PEI core |
| `pei-core` | the SEC code, and then the [PEI core](#the-pei-core) of an image, which starts the PEI modules of the image by itself |
| `pei`, `dxe`, `smm` | a [single module](#running-a-module): a PEI module, a DXE driver or an SMM driver, 32-bit or 64-bit. The SMI handlers that an SMM driver registers are listed, and called only when the command asks for one with `--smi` |

All but `smm` can also run a changed copy of the image, and say if the firmware takes another way with it, see
[Comparing images](#comparing-images). None of them starts a whole firmware or an operating system. QEMU does that.

## Installing

It needs Python 3.9 or later and the package `unicorn`, the engine that emulates the processor. `requirements.txt` names
the version that the tests run with, as another one can give other results:

```
git clone https://github.com/LongSoft/UEFIEmulate
cd UEFIEmulate
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Then run it in this folder with `.venv/bin/python -m uefiemulate`. On Windows the first command for Python is
`py -m venv .venv`, and the programs are in `.venv\Scripts` instead of `.venv/bin`. On Windows for ARM it has to be a
Python for x64, as there is no package of `unicorn` for ARM.

`--version` prints the version of UEFIEmulate and that of Unicorn, as a result depends on both.

## Running a module

```
.venv/bin/python -m uefiemulate pei Module.efi
.venv/bin/python -m uefiemulate pei 11110000-0000-4000-8000-000000000000 --image bios.bin
.venv/bin/python -m uefiemulate dxe 22220000-0000-4000-8000-000000000000 --image bios.bin
.venv/bin/python -m uefiemulate smm 33330000-0000-4000-8000-000000000000 --image bios.bin
```

The module is a PE32 or TE file, or the GUID of a file in the image. If several files have this GUID, the first one
runs. A line on stderr says where that is, if the code of another one isn't the same. Files in packed data are only
compared if the image has to be unpacked anyway.

The image is where the module sees the flash, with its end at 4 GB. If a volume ends with a volume top file, the last
such volume is the end, and what follows it is left out. Of an image over 64 MB only the last 64 MB are at an address,
and of one below 4 KB nothing is. The output says so.

A file can have a checksum of its content, or else a fixed value in its place. If that is wrong, a core of EDK II finds
neither this file nor what is behind it in its volume. The emulator still finds them, as some cores do, and a line on
stderr says so. The answer about a changed image has such a line if the checksum is right in the original. Volumes with
the first version of the file system aren't checked, as EDK II doesn't know them, and `pei-core` leaves it to the core
of the image.

A module in packed data needs UEFIExtract of [UEFITool](https://github.com/LongSoft/UEFITool) 0.42 or later, which
finds all files of an image. The emulator runs it if `--uefiextract` or the variable `UEFIEXTRACT` names the program, or
if it is in the path of programs. Data that UEFIExtract can't unpack is named on stderr, as the module may be in it. So is
an item of a type that the emulator doesn't know yet, if it is a file, a section or a volume by its header.

| Option | What it does |
|---|---|
| `--msr N=VALUE`, `--port N=VALUE`, `--memory ADDRESS=VALUE` | the value of a register. One in memory can be anywhere that isn't taken |
| `--cpuid FUNCTION=EAX,EBX,ECX,EDX` | what this function of CPUID gives, such as `--cpuid 1=40651`. The registers that are left out keep the values of the engine, and are still "Made up" |
| `--stand-in GUID[=STATUS]` | gives the module a PPI or protocol whose functions only return the status, 0 if not given |
| `--stand-in GUID=reset` | the same, but its functions ask for a reset, which ends the run. So does the real `EFI_PEI_RESET_PPI`, `EF398D58-9DFD-4103-BF94-78C6F4FE712F`. With a status instead, a module can go on behind a reset, and look as if nothing was wrong |
| `--at ADDRESS` | puts the module there, instead of in the flash or anywhere in memory |
| `--seconds N` | how long the entry and each notification may take, a day (86400) at most |
| `--total-seconds N` | how long all of it may take together, with the drivers that the module depends on. The run ends at the limit then, with a result. The time that UEFIExtract takes for the image isn't in it. If not given, the original and each changed image have an hour of their own, or ten times `--seconds` if that is more |
| `--log` | prints on stderr what happens on the way |
| `--uefiextract PROGRAM` | where UEFIExtract is. A name without a folder is looked for in the path of programs, and then in the current folder |
| `--tree FILE`, `--tree-data FILE` | what `UEFIExtract IMAGE utef --data FILE` wrote before, instead of running it. The image is in it. The first can be a pipe |
| `--utef` | prints the result for programs, in [UTEF](https://github.com/LongSoft/UTEF), the exchange format of UEFITool. If nothing could run, the stream says why. With changed images there are [more streams](#streams-for-programs) |

For `pei` and `dxe`:

| Option | What it does |
|---|---|
| `--reads` | lists what was read of the image, by places in the file, and by which module. What a service of the emulator looks at to find a file isn't in it. A module that hashes much takes far longer with it, so `--seconds` may have to give it more time |
| `--changed IMAGE` | runs the same with a changed copy of the image, of the same size, and [compares](#comparing-images). Can be given more than once |
| `--flip PLACE` | the same with a copy that the emulator makes: the byte at this place of the file has all bits the other way. Can be given more than once, each for a copy of its own |
| `--control` | if a changed image takes no other way, runs it again with a damaged byte at each changed place, see [Comparing images](#comparing-images) |

Only for `pei`:

| Option | What it does |
|---|---|
| `--boot-mode N` | the boot mode, 0 if not given |
| `--first GUID` | runs this module of the image before the module, as the PEI core would have done. Its PPIs, HOBs and notifications stay, as does the boot mode. Can be given more than once, and they run in that order. The module that keeps the PCDs is one that many others need |
| `--hardware` | gives the module the timers, serial ports and clock that DXE drivers have, see [below](#what-the-result-means). Without it they are 0, and a module that waits for a timer waits for ever |
| `--volume-hobs` | puts a HOB for each volume of the image into the list of HOBs, as many boards do before the module runs. Some modules that check a volume look for it there, and read from address 0 if there is none |
| `--installed-only` | runs no notification whose PPI nobody installs. Without this option it runs at the end, with a stand-in. The PPI is then "Not found", if `--stand-in` doesn't give it |

Only for `dxe` and `smm`:

| Option | What it does |
|---|---|
| `--alone` | runs the module without the drivers that it depends on |
| `--first GUID` | runs this driver of the image before all others. Can be given more than once |
| `--event NAME` | what happens after the entry: `end-of-dxe`, `ready-to-lock`, `ready-to-boot`, `exit-boot-services`, `virtual-address-change`, or the GUID of another group of events. Can be given more than once, and they come in this order |
| `--variable GUID:NAME=HEX` | a UEFI variable that is there. All others are missing |
| `--hob GUID=HEX` | a HOB with this content, by which PEI told the driver something. Can be given more than once |
| `--late-volumes` | leaves the volumes of the image out of the list of HOBs. Some drivers only check volumes that PEI didn't know |

Only for `smm`:

| Option | What it does |
|---|---|
| `--smi NUMBER` or `--smi GUID` | after the module ran, calls the handlers of this software SMI, by its number, or of this GUID. They are called in the order they were registered, until one returns success or an error. Those of the drivers that the module depends on are called too |
| `--buffer FILE` | a buffer in memory outside of SMRAM, with the bytes of the file, which can't be empty. A handler of a GUID gets it and its size. A handler of a software SMI only finds it by a register, see `--register` |
| `--register NAME=VALUE` | a register that the processor saved, such as `RBX`. The value `buffer` is the address of the buffer, and needs `--buffer`. Can be given more than once |

A handler of a software SMI gets what it gets on a board: the context that it registered with, and as its buffer an
`EFI_MM_SW_CONTEXT`, with the number of the SMI and 0 for the processor and the data port. Port B2h shows the number
too.

After the result of the module, a call prints which handler ran, how it ended, the buffer after the call, and what it
did outside of SMRAM. If the last handler that was called is that of a driver that the module depends on, `Called` names
the driver, and so does each line about something that such a driver did:

- `Outside: write 4 bytes at 8000000h, from the buffer` is an access to the buffer, or through a pointer that the
  handler read from the buffer. Every value of the size of a pointer that is 1000h or more counts as a pointer, to the
  page of memory that begins there. So a size or a number in the buffer can count as one too. A read or write through
  such a pointer is listed in SMRAM as well, as the caller of the SMI chose the address. In the part of the stack that
  is in use, where the handler has its own values, only an access at the very address of the pointer is listed.
- `Outside: read 4 bytes at 8000000h, from code at 2000123h` is an access to memory outside of SMRAM and of the stack,
  made by the instruction at the place given. What functions of the emulator do for themselves is not listed. Neither
  is an access to SMRAM through a pointer that the caller gave in a register, as the emulator doesn't follow those.
- `Outside: runs code at 1000h, from the buffer` is a call of code outside of SMRAM.
- `Outside: calls LocateProtocol of the boot services, from code at 2000123h` is a call of a function of the emulator
  that is outside of SMRAM on a board: a service of DXE, or a function of a protocol of DXE.
- `Outside: 12 more accesses are not listed` stands for those after the first 1000 different reads, or the first 1000
  different writes and calls.
- `Made up by the handler` is what "Made up" is for the module, see below, for this call alone.
- `Handler:` stands in front of all else that is listed for the module too, such as a protocol that was not found, a
  variable or a code on port 80h.
- `The handler never read the buffer` is printed when a buffer was given, and no handler read from it.

All of this is listed only while a handler runs. The exit code follows the rule below, with 2 for a handler that returns
an error and 1 when no handler is registered for the number or GUID.

With `--utef`, the call is a `call` line with `what` `handler`, what the handler did outside of SMRAM are `access`
lines, and the buffer after the call is in the `state` line. An `access` through a pointer from the buffer has
`"x-through-buffer":true`, and a call of a function of the emulator has its name in `x-service`. Other lines about the
handler, such as an `interface` that it didn't find, have `"x-handler":true`, as the entry has lines of these kinds
too. Their `module` is the driver that did it. A `code` has it in `x-module`, if it isn't the module itself.

A handler has the services of its MM system table, which find only MM protocols and give memory in SMRAM. It should not
call the boot services (PI 1.10, IV-1.10), which only the entry of the driver has (IV-1.8), as that leaves SMRAM. If it
does so, they work as for the entry: they find DXE protocols and give memory outside of SMRAM, and the call is listed.
After `ready-to-lock` it is a fault.

All numbers but the seconds are hexadecimal.

The exit code follows one rule for all kinds of modules:

- **0** if the entry of the module and all its notifications returned without an error. A warning is no error.
- **2** if one of them returned an error, or ended in another way: with a fault, a reset, an endless loop, a wait for
  hardware that never changes, or the end of the time.
- **1** for wrong arguments and files that can't be used.

The drivers and modules that ran before a module don't count.

## Drivers that a driver depends on

A DXE or SMM driver has an expression that names the protocols it needs. Before it runs, the emulator looks for them
among the other drivers of the image:

1. It takes the drivers that contain the GUID of such a protocol, and runs one after another until one has installed
   it. Each of them gets what it depends on itself in the same way.
2. The drivers of the a priori file come first, as in the DXE core. For an SMM driver, DXE drivers come before other SMM
   drivers.
3. No driver runs twice, each one gets 50 seconds, and not more than 80 are tried for one protocol.
4. A protocol that nobody installs is in the output as "Depends on", and the module runs all the same.

Many of them fail without their hardware. What they did until then stays, and the output says how each one ended, except
for a needed driver that takes too long: the run starts again without it, and the output lists it as ending at the
limit. In an image with many of these, a run can take many minutes, as each one adds its 50 seconds and those of the
drivers before it. `--total-seconds` limits all of that, and the output then says in which driver the run ended. Ctrl-C
ends the run too, but without a result.

No line with "Depends on" means that all protocols were there, not that they work as on a board. Without a tree of the
image, the output says "Depends on: unknown" instead.

## Comparing images

The firmware itself can say whether it takes a changed image, before that is on a board. Its own SEC code or PEI core
can run with both images, or a single module that checks something:

```
.venv/bin/python -m uefiemulate sec original.bin --changed new.bin
.venv/bin/python -m uefiemulate pei-core original.bin --changed new.bin
.venv/bin/python -m uefiemulate pei GUID --image original.bin --changed new.bin
```

The answer for each changed image is one of these:

- **DIFFERENT:** the firmware took another way. Many go to recovery, boot mode 20h, when a hash doesn't fit.
- **SAME:** nothing is different, and each changed byte was read. So nothing shows that somebody found something else in
  the changed bytes.
- **NO ANSWER:** everything else, with the reason. Mostly nobody read the changed bytes. If only something else was
  written, or left in a HOB, that can be a verdict, but it can also just come from the other data. There is no answer
  either if a run took too long.

Below the answer are the changed bytes, by their places in the image, and what read them. The exit code is 2 if an image
is different, 3 if none is and one has no answer, 0 if all are the same, and 1 for wrong arguments and files that can't
be used.

The commands don't look at the same things, so SAME says more with `pei-core` than with a single module. For `sec` see
[The SEC code](#the-sec-code):

| | `pei-core` | `pei` and `dxe` |
|---|---|---|
| another way | other modules start, or in another order, the boot mode or a code on port 80h is another one, or the run ends in another way | the module, or one before it, has another ending, notification, status code, boot mode, or value on a port, or installs something else |
| what else has to be the same | the code that ran, what the modules returned, and what went to ports, MSRs and registers and into the HOBs | all other lines of the result, but for how often it looked at a register. Other code can have run |
| who has to read the changed bytes | modules of the image, or the SEC code. The core doesn't count, as it can copy a whole volume without a check | the module, or one before it |

SAME doesn't say that the image starts on a board, only that this part of the firmware took the same way here. What the
processor or a security processor checks before any code of the image runs is never part of it. With `pei-core` the
checks of the DXE phase are missing, and those of the SEC code too if the output says that the handoff is made up. A
module can also only note in memory what it found, for a later phase, and that isn't seen.

So SAME can also mean that nobody checks the changed bytes. `--control` finds that out: it damages the changed image at
each changed place, one byte at a time, and runs it again. SAME stays only if each damaged byte is noticed, which is any
difference from the original, also in a HOB. Otherwise the answer is NO ANSWER. The lines below it say which places were
noticed, and how. Look at that: damaged code can fail, and damaged packed data can't be unpacked, without anybody
checking it. The control takes one more run for each place, 32 at most. If there are more, those near to each other
count as one place, and the control says nothing about the rest of it.

If a hash is made anew, it can be in a HOB too, as the core copies the volume that it is in. Then the answer can't be
SAME. The control runs all the same, and says if each damaged byte makes the firmware go another way, and the changed
image doesn't. That is a good sign, but still NO ANSWER, as what is in the HOB can also be a verdict.

### A single module

A module that checks something can tell its verdict in many ways: by a status code and an endless loop, by the boot
mode, by a PPI, or by a byte in a HOB. To learn what its verdict looks like, change a byte of what it checks. `--reads`
lists what is read of the image, and so where a changed byte can make a difference. `--flip` changes one there, without
another file:

```
.venv/bin/python -m uefiemulate pei GUID --image original.bin --reads
.venv/bin/python -m uefiemulate pei GUID --image original.bin --flip 7A3000
```

The answers come behind the result for the original, with the lines of the result that aren't the same. A module that is
named by its GUID, and the modules that run before it, are those of the changed image. A module that runs without the
others can read something and never come to a verdict. Then `--control` gives NO ANSWER, and `pei-core` may do better.

### The PEI core

The core needs what the code before it leaves: temporary memory with its stack in it, and the handoff, which says where
that and the boot volume are. So the [SEC code](#the-sec-code) of the image runs first, and the core goes on with
everything as that left it, also the registers. A core can't run without a board as it is, so the original is tried
first until most of its modules start:

- **A module that never comes back,** mostly as it waits for hardware, is left out: it returns 0 at once. If others need
  it, it stays, and the module that called it there is left out.
- **The module that makes the memory work** is replaced by a stand-in, which tells the core of 256 MB of memory. It also
  tells the core of the volume that the core is in, unless another module has done that.
- **The handoff** is made up if the SEC code doesn't come to the core, or if many more modules start with one that is
  made up. That is only tried if the core gets no memory with what the SEC code left, or starts fewer modules than a
  first look at the other way does. It has the form that the core takes. Then the SEC code doesn't run for the changed
  images either.

```
Original: 42 modules started, memory installed, boot mode 0h (normal), ended: loop in PeiCore, it is in an endless loop
Handoff: what the SEC code of the image left
Replaced: MemoryInit 22220000-0000-4000-8000-000000000000, by a stand-in that installs memory
```

If the SEC code needs a guess to come to the core, the output has the same lines about it as that of `sec`. The SEC code
of each changed image runs before its core. If it doesn't come there any more, that is the answer. If it does, and only
went another way before that, the reasons begin with `in the SEC code`. What it left for the core doesn't count by
itself, as the run of the core shows what that means.

The output names the modules that were left out or replaced, and a check that one of them would have made is missing.
The changed images run with the same choice, so a module that hangs only with a changed image is not left out. Then the
answer is DIFFERENT, or NO ANSWER if the time was over first. Random numbers are the same in each run. All of this can
take some minutes.

| Option | What it does |
|---|---|
| `--changed IMAGE` | a changed copy of the image, of the same size. Can be given more than once |
| `--flip PLACE` | the same with a copy whose byte at this place of the file has all bits the other way. Can be given more than once, each for a copy of its own |
| `--control` | if a changed image takes no other way, runs it again with a damaged byte at each changed place, see [Comparing images](#comparing-images) |
| `--leave-out GUID` | leaves this module out, besides those that are found. Can be given more than once |
| `--memory-at GUID` | the module that the stand-in for the memory replaces |
| `--msr`, `--port`, `--memory`, `--cpuid`, `--log` | as for a single module |
| `--pci` | as for the [SEC code](#the-sec-code). It counts for the core too, but not with a handoff that is made up |
| `--seconds N` | how long each run may take, 300 if not given. The runs that look for modules to leave out get 40 at most |
| `--total-seconds N` | how long all runs may take together. The images that are left then have no answer. If not given, the original and each changed image have an hour of their own, or ten times `--seconds` if that is more |
| `--utef` | prints streams in [UTEF](https://github.com/LongSoft/UTEF) for programs, one for the original and one for each changed image, see [Streams for programs](#streams-for-programs) |

Some firmwares check their hashes only if a register says that Boot Guard is on, for example with `--msr 13A=10000007D`.

The core has to be in a volume that isn't packed. If the SEC code runs in a copy of the flash in memory, so does the
core, and it can't run without the SEC code. After the SEC code, registers behave as in the section about it. With a
handoff that is made up, the registers with values that fit a board are those of DXE drivers, see below. Without
`--changed` the exit code is 0 if the core got its memory, and 3 if not.

### The SEC code

The SEC code is what a processor runs from its reset to the start of the PEI core. It can check volumes before the PEI
core has them. `pei-core` runs it too, but `sec` runs nothing else, so it is quicker and says more about it:

```
.venv/bin/python -m uefiemulate sec bios.bin
.venv/bin/python -m uefiemulate sec bios.bin --flip 63
```

The first command tells whether the SEC code comes to the PEI core, and the codes that it shows at port 80h. If it
doesn't come there, the output has the reason and what was written last. The second command does the same, and then runs
a copy of the image whose byte at 63h is changed. If the SEC code checks this byte, the output can look like this:

```
Original: hands over to PeiCore 00000000-0000-4000-8000-0000000000C0, at FFFC2E5Ch
Port 80h: 1 2
Byte 63h flipped: DIFFERENT
  it does not hand over to the PEI core: it is in an endless loop, at FFFC11E4h
  before that it writes 4C6F6F70h to port E8h
  port 80h shows nothing more instead of 2h
  1 changed byte at 63h, read by the SEC code
```

The image has to have the code for the reset at its end, as the image of a whole flash mostly has.
[Running a module](#running-a-module) says which part of it is at an address. `sec` runs all of the SEC code, in the
image's own order, on a board without a chipset:

- **Registers** in memory, of PCI devices and MSRs keep what is written to them, and are 0 before that. Ports are
  always 0. This is also so where nothing is at an address, as no board tells the code about that. Only timers, the
  clock, serial ports and the few MSRs that a reset sets have other values. The bit that starts a message to another
  part of an Intel chipset (PCI register D8h of 0:1F.1) is 0 again at once.
- **The cache** is memory as soon as the code has set it up for that and switched it on. The only other memory is that
  for old programs, from C0000h to 1 MB, unless the SEC core is made for an address in memory. The security processor of
  some boards with a processor of AMD copies the flash there first, and `sec` starts in such a copy then. What is read
  of the copy counts as read of the image.
- **The processor** is the first one of the board. An image with the table for the security processor of AMD gets one of
  AMD, others get that of the engine. `--cpuid` gives another one. For a 64-bit SEC core it says that it has AVX, as such
  code keeps registers in the upper halves of the YMM registers. The two instructions for that work, but no others of
  AVX, so code that uses more of it ends in a fault.

The answer is DIFFERENT if the PEI core doesn't start any more, if it is another one, or if port 80h shows other codes.
The lines below it say where the run ended, and what was written last before that, which can be an error code. There is
NO ANSWER if only other code runs, something else is written to registers or the flash, or the PEI core finds something
else in memory or in the registers of the processor. That can be a verdict, but can also come from the other data. What
calls that are over left below the stack doesn't count. A line names it.

The original decides how the board starts, such as with which processor, also for its changed copies. No board asks the
image for this.

If the original doesn't come to its PEI core, it mostly waits for hardware that isn't there. Then `sec` runs it again
and again, and gives 80h or FFFFFFFFh to one register after another that has no value. That is the bit by which much
hardware says that it is ready, or all bits. If the PEI core starts in one of these runs, all changed images run with
this value too, and the output has it as an option:

```
Original: hands over to PeiCore 00000000-0000-4000-8000-0000000000C0, at FFFC2E5Ch, but only with a guess
Guess: --pci 1:1D.1:F0=80, found in 3 runs
Without it: does not hand over to the PEI core: it waits for PCI register F0h of 1:1Dh.1, at FFFC1204h
```

Up to three registers get a value like that. Nobody knows what a board has there, so the code can go another way with a
guess than on the board. A value that you know is better, and with it there is no search. The search takes half of the
time for all runs at most. If no guess helps, no changed image has an answer. Some code checks something only if a
register says so, as with [the PEI core](#the-pei-core), and needs the value of this register too.

An error can come behind a delay of minutes. So the run of a changed image ends when it looked at the hardware ten times
as often as the original, and at least a million times. This is the same on every computer. The answer is DIFFERENT if
the code showed other codes or wrote to other registers up to there, and else there is none, as it could still go on.

| Option | What it does |
|---|---|
| `--changed`, `--flip`, `--control`, `--msr`, `--port`, `--memory`, `--cpuid`, `--log` | as for the PEI core |
| `--pci BUS:DEVICE.FUNCTION:REGISTER=VALUE` | the value of a PCI register behind the ports CF8h and CFCh, such as `--pci 0:1F.0:A0=80`. All of these are hexadecimal. Registers of PCI devices that are in memory need `--memory` |
| `--seconds N` | how long each run may take, 60 if not given |
| `--total-seconds N` | how long all runs may take together, as for the PEI core |
| `--utef` | [streams for programs](#streams-for-programs) |

The SEC core can be a 32-bit or a 64-bit one. The PEI core has to run where it is in the flash, or in the copy of that.
Without `--changed` the exit code is 0 if the PEI core starts, and 3 if not.

### Streams for programs

With `--utef` there is a stream for the original first, and then one for each changed image, as soon as its answer is
known. They come in the order of the text: those of `--changed`, then those of `--flip`. Each names its image by the
hash, and has what the run with this image left, but nothing of the runs for `--control`. A copy that is the same as the
original doesn't run, so its stream has none of this. The answer is a message with the code `same`, `different` or
`no-answer`, and messages with the codes `reason` and `changed-bytes` are behind it. `--reads` is only for the original.

The exit code in a stream is the one that the program would have for this image alone, so the program itself can end
with another one. For a changed image it is that of the answer.

A stream of `pei-core` has the modules that started, what they returned, the codes, the HOBs and the boot mode. Each
module that was left out or replaced has a message with the code `left-out` or `replaced`. Its call returned success
only because the emulator said so. A message with the code `handoff` or `made-up-handoff` says what the core started
with, and `guess` is that of the SEC code. If the SEC code of a changed image doesn't come to the core, its stream has
only the answer. `x-starts` of a module says if it started in the `flash`, in `memory` or in both. A
module that only packed data has is at no place that is known, and its GUID is in `x-guid`.

A stream of `sec` has the SEC core as its only module, and the codes. If the PEI core starts, that is a message with the
code `hands-over`, whose `x-guid` and `x-address` say which core it is and where it starts. Any other end is a `call`,
with what was written last in a message with the code `last-writes`. If the original needs a guess, each stream has it
in a message with the code `guess`. The stream of an image without a SEC core that could be found has no `item` for it.

## What the result means

The emulator can't know what a board would answer. A register that nobody gave a value is 0, a PPI or protocol that
nobody installed isn't found, and a service that isn't written yet returns an error. What CPUID says comes from the
engine if `--cpuid` doesn't give it, apart from functions 15h and 16h, whose clock fits the time stamp counter. Random
numbers always come from the engine. Each of these is in the output, as "Made up" or "Not found". A module can take
another way because of them, so look at these lines before you believe a result. After 300 names the rest is counted
together, as "other places". `sec` and `pei-core` only print how many there are, and `--log` names them.

For DXE and SMM drivers, for the SEC code and a PEI core, and for PEI modules with `--hardware`, some registers have a
value that fits a board better than 0. They are "Made up" too: the timers at ports 408h, 508h, 808h and 1808h, at port
42h and at FED00000h go on, the serial ports at 3FDh and 2FDh are always ready, and the MSRs C0010064h to C001006Bh give
the clock of the processor. A value from the command line goes before all of these.

A known GUID has its name in brackets behind it, such as `Not found: PPI 7408D748-FC8C-4EE6-9288-C4BEC092A410
(EfiPeiMasterBootModePpiGuid)`. The names come from `uefiemulate/guids.csv`, a copy of UEFITool's `common/guids.csv`. A
driver has the name that the image gives it. With `--utef` there is only the GUID, as in the calls from Python.

With `--log`, the first use of a register names the instruction, but for a register in memory only the start of the code
around it: "first used in the code from".

Some things are different from a board without a line in the output. What this list says about HOBs, notifications, the
order of volumes and PCI registers isn't for `sec`, which has [a board of its own](#the-sec-code):

- **The list of HOBs** of a PEI module has only its first one, for the handoff, and with `--volume-hobs` those of the
  volumes. HOBs about memory and the processor are missing.
- **Control registers** and the descriptor tables are the ones of the engine. With `sec` the control registers start
  with the values of a reset.
- **Notifications** run as the PEI core runs them. One whose PPI nobody installs runs at the end, with a stand-in,
  or with `--installed-only` not at all.
- **Volumes** come in the order of the PEI core: first the one that the processor starts from, then the others.
- **Writes to flash** change nothing, as on a board, and are counted.
- **PCI registers** are always 0.
- **Interrupts and other processors** don't exist.
- **Time** goes on only when a module looks at a timer, by 0.3 milliseconds for each look, or when it calls `Stall`. So
  waits are soon over, and two runs give the same result, unless the module asks for random numbers.
- **The same codes** on port 80h again and again, with a wait after each, are an endless loop. That is what many modules
  do when they find that something is wrong.

DXE drivers see a bit more of a board than PEI modules:

- **Protocols** of the emulator are the ones for firmware volumes, CPU I/O and status codes, and the question of
  whether this is SMM. The architectural protocols are there with functions that do nothing, and are "Made up".
- **HOBs** describe the memory, the processor and the volumes of the image, and hold the PCD database for PEI.
- **Variables** can be written and read again. Signatures aren't checked.
- **Notifications** for an event run by their levels. A timer never fires, but a wait for one is over at once. What the
  module still waits for is in the output.
- **The first megabyte** ends with the last 128 KB of the flash.

SMM drivers have all of that, and besides:

- **SMRAM** of 16 MB, open for everybody. A driver of this phase, its pool and its pages are in it.
- **Protocols of SMM** are apart from the others: what is installed inside isn't found outside. The emulator has the
  ones for the saved state of the processor, CPU I/O, variables and status codes, and those by which a driver registers
  for an SMI: by software, sleep, a timer, USB, a GPI, the two buttons or an I/O trap.
- **Handlers** are in the output with what they are for and where their function is. With `--smi` one of them is called,
  with a buffer from outside of SMRAM. An SMI that the driver triggers is "Made up", and calls none of them.
- **The boot services** are gone after the event `ready-to-lock`. A driver that calls one later ends with a fault.

## Using it from Python

```python
from uefiemulate import dxe, pei, tree

runner = pei.Pei(image, pei.Options(boot_mode=0x11), print)
result = runner.run(module)
print(result.ending.kind, result.statuses, result.made_up)
print(runner.call(guid, 0, runner.services))
runner.close()

files = tree.extract(image, 'UEFIExtract')
runner = dxe.Dxe(image, dxe.Options(events=['end-of-dxe']), print, files)
result = runner.run(module)
print(result.ending, result.unmet, runner.call(guid, 0, argument))
runner.close()
```

`image` and `module` are bytes. `call()` calls a function of a PPI or protocol that the module installed, by its number
in the interface. Its arguments are numbers. `runner.interface(guid)` is the address of the interface itself, which many
functions want, and `runner.machine.allocate(size)` and `runner.machine.write(address, data)` put data into memory. A
protocol that an SMM driver installed inside SMM is not found by it, and `call()` raises `ValueError` for it. `close()`
frees the memory of the emulated machine, which is a lot.

For an SMM driver, `runner.smi(which, buffer=b'', registers=None)` calls its SMI handlers after `run()`, as `--smi`
does. It raises `ValueError` if no handler is registered for `which`, and else returns an `Smi`:

| Field | What it is |
|---|---|
| `ending` | how the last handler that was called ended |
| `buffer` | the bytes of the buffer after the call |
| `outside`, `left_out` | the list of `Access`, and how many accesses it leaves out |
| `made_up`, `codes`, `statuses`, `status_times`, `installed`, `missing`, `variables`, `codes_left`, `notifications` | what a result of `run()` has too, for this call alone, and for all drivers |
| `stand_ins` | the GUIDs of the made-up protocols that the call asked for |
| `owners` | for what only other drivers than the module did: the GUID of the driver, by the name of the field and the entry |
| `lists_left` | how many entries these lists leave out, by the name of the list |
| `read_buffer` | whether a handler read bytes of the buffer |
| `owner` | the GUID of the driver whose handler was the last one, or `''` for the module |
| `span` | where the buffer was: the address of its size, which is in front of it, and that of its end |

An `Access` is something that a handler did outside of SMRAM, or through a pointer from the buffer:

| Field | What it is |
|---|---|
| `kind` | `read`, `write` or `run` |
| `address`, `size` | what it used. A call has the size 0 |
| `place` | the address of the instruction, or `'buffer'` for the buffer and what a pointer from it leads to |
| `times` | how often |
| `service` | the name of the function of the emulator, if a call is one of these |
| `code`, `owner` | the instruction that did it first, also if `place` is `'buffer'`, and the GUID of its driver, or `''` for the module |

`Called` in the output of a driver, and `calls` in its result, count how often the first instruction of a function runs.
A function that begins with a loop back to its start is counted for each turn.

The value of a port, an MSR or a register in memory can be a function. It gets what the module writes, or `None` for a
read, and returns what is read. A stand-in can be a function of the number of the called function and its arguments.
A module that runs for more than a second starts again with more time, so such a function is also called for runs that
don't count.

## Tests

`.venv/bin/python -m unittest discover -s tests` runs them in this folder. Most of them build their modules with Clang
and `lld-link`, and are skipped without these. `tests/utef` holds copies of the examples of the UTEF repository.
GitHub runs them on Linux, macOS and Windows after each push, with Python 3.9 and with a new one.

## Licence

2-clause BSD, see `LICENSE`. Unicorn is under the GPL, version 2, and isn't part of this repository.
