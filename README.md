# UEFIEmulate

Runs code of a UEFI firmware on an emulated processor, and tells what it did. It is made for looking into a module
without a board, and for asking the code of a firmware what it thinks about a changed image.

| Command | What it runs |
|---|---|
| `sec` | the SEC code of an image: all that a processor runs from its reset to the start of the PEI core |
| `pei-core` | the SEC code, and then the PEI core, which starts the PEI modules of the image by itself |
| `pei`, `dxe`, `smm` | a single module: a PEI module, a DXE driver or an SMM driver. An SMI handler of the driver can be called too |

The code can be 32-bit or 64-bit. No command starts a whole firmware or an operating system. QEMU does that.

## Installing

It needs Python 3.9 or later and the package `unicorn`, the engine that emulates the processor:

```
git clone https://github.com/LongSoft/UEFIEmulate
cd UEFIEmulate
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Run it in this folder with `.venv/bin/python -m uefiemulate`, which the examples below shorten to `uefiemulate`. On
Windows the programs are in `.venv\Scripts`, and Windows for ARM needs a Python for x64.

Drivers of an image are mostly in packed data. So `dxe` and `smm` also need UEFIExtract of
[UEFITool](https://github.com/LongSoft/UEFITool) 0.42 or later for an image, as does `pei` for a packed module. It has
to be in the path of programs, or `--uefiextract` says where it is.

## Running an image

```
$ uefiemulate pei-core bios.bin
Original: 3 modules started, memory installed, boot mode 0h (normal), ended: loop in PeiCore, it is in an endless loop
Handoff: what the SEC code of the image left
Replaced: MemoryInit 22220000-0000-4000-8000-000000000000, by a stand-in that installs memory
```

There is no board, so a stand-in takes the place of the module that makes the memory work. Modules that wait for
hardware are left out. The output names each of them. The run goes on until the core needs more of a board than there
is, so an end in a loop or with a fault is no error by itself.

`sec` is quicker, as it stops where the PEI core starts. SEC code that waits for hardware gets a value for the register
that it waits for, if one can be found. That is a guess, and the output says so:

```
$ uefiemulate sec bios.bin
Original: hands over to PeiCore 00000000-0000-4000-8000-0000000000C0, at FFFC8B24h, but only with a guess
Guess: --pci 1:1D.1:F0=80, found in 1 run
Without it: does not hand over to the PEI core: it waits for PCI register F0h of 1:1Dh.1, at FFFC6C5Dh
Port 80h: 1 2
```

## Comparing a changed image

The firmware itself can say whether it takes a changed image, before that is on a board:

```
$ uefiemulate pei-core bios.bin --changed new.bin
...
new.bin: DIFFERENT
  boot mode 20h (recovery) instead of 0h (normal)
  1 changed byte at 65h, read by Verifier
```

| Answer | What it means | Exit code |
|---|---|---|
| SAME | the firmware took the same way, and its SEC code or modules read each changed byte | 0 |
| DIFFERENT | it took another way, such as to recovery or into an endless loop | 2 |
| NO ANSWER | anything else, with the reason. Mostly nobody read the changed bytes | 3 |

- **SAME isn't a promise that the image starts on a board.** Checks that the processor makes before any code of the
  image runs, and those of phases that didn't run, aren't part of it.
- **`--control`** finds out if anybody checks the changed bytes at all. It damages them, one place after another, and
  SAME only stays if the firmware notices each time.
- **`--flip PLACE`** needs no second file: it changes the byte at this place of the image.
- **`sec`, `pei` and `dxe`** compare in the same way. `pei-core` sees the most.

## Running a single module

The module is a file, or the GUID of a file in an image:

```
uefiemulate pei Module.efi
uefiemulate pei 11110000-0000-4000-8000-000000000000 --image bios.bin
uefiemulate dxe 22220000-0000-4000-8000-000000000000 --image bios.bin --event ready-to-boot
uefiemulate smm 33330000-0000-4000-8000-000000000000 --image bios.bin --smi 42 --buffer data.bin
```

The output has how the module ended, what it installed, looked for and wrote, and what it read that nobody knows. The
drivers that a DXE or SMM driver depends on run before it. For an SMI handler it also lists each access to memory
outside of SMRAM.

The exit code is 0 if the module and its notifications returned without an error, 2 if not, and 1 for wrong arguments
and files that can't be used.

## Options that help most

`uefiemulate COMMAND --help` lists all of them. Numbers are hexadecimal, but for seconds.

| Option | What it does |
|---|---|
| `--msr`, `--port`, `--memory`, `--cpuid`, and `--pci` for `sec` and `pei-core` | the value that a register has, such as `--msr 13A=10000007D`. Some firmwares only check their hashes if a register says that Boot Guard is on |
| `--reads` | with `pei` and `dxe`: lists which parts of the image were read |
| `--first GUID` | with a single module: runs another one of the image before it, such as the one that keeps the settings (PCDs) |
| `--stand-in GUID` | with a single module: gives it a PPI or protocol that nobody else installs |
| `--seconds N` | more time for a run that ended at the limit |
| `--log` | tells on stderr what happens on the way |
| `--utef` | prints the result for programs, in [UTEF](https://github.com/LongSoft/UTEF) |

## How far to trust a result

The emulator can't know what a board would answer. A register that nobody gave a value is mostly 0, and a protocol that
nobody installed isn't found. A module can take another way because of that. So look at the lines "Made up" and "Not
found" before you believe a result, and give the values that you know.

## More

- [AGENTS.md](AGENTS.md) has the exact rules of the answers, all that `--help` has no room for, and the streams in UTEF.
  It is written for coding agents and authors of scripts.
- [DEVELOPMENT.md](DEVELOPMENT.md) is for those who change the emulator, or use it from Python.

## Licence

2-clause BSD, see `LICENSE`. Unicorn is under the GPL, version 2, and isn't part of this repository.
