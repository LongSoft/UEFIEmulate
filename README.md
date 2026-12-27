# UEFIEmulate

Runs single UEFI modules on an emulated processor, and tells what they did. It is made for looking into a module
without a board, and for asking the code of a firmware what it thinks about a changed image.

PEI modules work, 32-bit and 64-bit ones. DXE drivers, and SMM drivers with the SMI handlers they register, come later.

It doesn't start a whole firmware or an operating system. QEMU does that.

## Installing

It needs Python 3.9 or later and the package `unicorn`, the engine that emulates the processor:

```
python3 -m venv .venv
.venv/bin/pip install unicorn
```

Then run it in this folder with `.venv/bin/python -m uefiemulate`.

## Running a module

```
python3 -m uefiemulate pei Module.efi
python3 -m uefiemulate pei 11110000-0000-4000-8000-000000000000 --image bios.bin
```

The module is a PE32 or TE file, or the GUID of a file in the image. The image is where the module
sees the flash, with its end at 4 GB. If a volume ends with a volume top file, the last such volume is the end, and
what follows it is left out.

A module in packed data needs UEFIExtract of UEFITool 0.42 or later, which finds all files of an image. The emulator
runs it if `--uefiextract` or the variable `UEFIEXTRACT` names the program, or if it is in the path of programs.
Data that UEFIExtract can't unpack is named on stderr, as the module may be in it.

| Option | What it does |
|---|---|
| `--boot-mode N` | the boot mode, 0 if not given |
| `--msr N=VALUE`, `--port N=VALUE`, `--memory ADDRESS=VALUE` | the value of a register. One in memory can be anywhere that isn't taken |
| `--stand-in GUID[=STATUS]` | gives the module a PPI whose functions only return the status |
| `--at ADDRESS` | puts the module there, instead of in the flash or anywhere in memory |
| `--seconds N` | how long the entry and each notification may take |
| `--log` | prints on stderr what happens on the way |
| `--uefiextract PROGRAM` | where UEFIExtract is |
| `--tree FILE`, `--tree-data FILE` | what `UEFIExtract IMAGE utef --data FILE` wrote before, instead of running it. The image is in it |
| `--utef` | prints the result for programs, in UTEF, the exchange format of UEFITool. Its description is in UEFITool's `common/utef` |

All numbers but the seconds are hexadecimal.

The exit code is 0 if the module returned, 2 if it ended in another way, and 1 for wrong arguments and files that
can't be used. Other ways to end are a fault, a reset, an endless loop, a wait for hardware that never changes, and
the end of the time.

## What the result means

The emulator can't know what a board would answer. A register that nobody gave a value is 0, a PPI that nobody
installed isn't found, and a service that isn't written yet returns an error. What CPUID says comes from the engine,
and so do the time stamp counter and random numbers. Each of these is in the output, as "Made up" or "Not found". A
module can take another way because of them, so look at these lines before you believe a result. After 300 names the
rest is counted together, as "other places".

Two things are different from a board without a line in the output:

- **The list of HOBs** has only its first one, for the handoff. HOBs about memory, the processor or volumes are missing.
- **Control registers** and the descriptor tables are the ones of the engine.

- **Notifications** run as the PEI core runs them. One whose PPI nobody installs runs at the end, with a stand-in.
- **Volumes** come in the order of the PEI core: first the one that the processor starts from, then the others.
- **Writes to flash** change nothing, as on a board, and are counted.
- **PCI registers** are always 0.
- **Interrupts, timers and other processors** don't exist.

A module that checks something can tell its verdict in many ways: by a status code and an endless loop, by the boot
mode, by a PPI, or by a byte in a HOB. To learn what its verdict looks like, run it for the original image and for one
with a changed byte, and compare the two results.

## Using it from Python

```python
from uefiemulate import pei

runner = pei.Pei(image, pei.Options(boot_mode=0x11), print)
result = runner.run(module)
print(result.ending.kind, result.statuses, result.made_up)
runner.close()
```

`image` and `module` are bytes. `close()` frees the memory of the emulated machine, which is a lot.

The value of a port, an MSR or a register in memory can be a function. It gets what the module writes, or `None` for a
read, and returns what is read. A stand-in can be a function of the number of the called function and its arguments.
A module that runs for more than a second starts again with more time, so such a function is also called for runs that
don't count.

## Tests

`python3 -m unittest discover -s tests` runs them. They build their modules with Clang and `lld-link`, and are skipped
without these.

## Licence

2-clause BSD, see `LICENSE`. Unicorn is under the GPL, version 2, and isn't part of this repository.
