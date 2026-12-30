# Developing UEFIEmulate

For people and coding agents who change the emulator, or use it from Python. What its results mean is in
[AGENTS.md](AGENTS.md).

## Tests

```
.venv/bin/python -m unittest discover -s tests
```

- **Clang and `lld-link`** build the modules that most tests run, from C. Without them these tests are skipped, which
  looks like a success. macOS has Clang, and Homebrew's `lld` has the linker. On Debian and Ubuntu these are the
  packages `clang` and `lld`, and on Windows LLVM has both.
- **One part alone:** `.venv/bin/python -m unittest discover -s tests -p test_sec.py`.
- **GitHub** runs them on Linux, macOS and Windows after each push, with Python 3.9 and with a new one.
- `tests/utef` holds copies of the examples of the [UTEF](https://github.com/LongSoft/UTEF) repository.
- `requirements.txt` has the version of Unicorn that the tests run with, as another one can give other results.

## Rules for changes

- **Partial over wrong.** What the emulator doesn't know it names, and it never guesses in silence. A new made-up value
  goes through `make_up()`, so that the output has it. When in doubt, the answer is NO ANSWER.
- **Every change has a test** that fails without it. Tests build their own modules and images, see `tests/firmware.py`,
  `tests/images.py` and `tests/modules.py`. Nothing of a real firmware gets in here, no names of files and no hashes.
- **An image is input that nobody checked.** Sizes, counts and names from it have limits, and names are printed so that
  they can't look like other lines.
- **Python 3.9** has to run all of it, and nothing but Unicorn is needed besides Python.
- **UTEF:** the output follows the published format. What only this emulator has begins with `x-`.
- **Fields** of options and results are used by other programs. New ones go to the end.
- **Lines** have at most 120 characters, but for tables. Comments say why, and not what.
- **Commits** are one per change, with an imperative title and a body that says what was wrong or missing and what is
  the case now.
- **Documents:** a new option gets its line in `--help`. What that has no room for goes into `AGENTS.md`, and into the
  `README.md` only what most people need.

## The parts

| Files in `uefiemulate/` | What they do |
|---|---|
| `__main__.py` | the command line |
| `machine.py`, `board.py`, `avx.py` | `Machine` is one processor with its memory, on which functions of a module run. `Board` starts at the reset, without memory, and `LaterBoard` is the same for the PEI core behind the SEC code |
| `phase.py`, `hardware.py` | what all phases share: the flash, the registers, tables of services, stand-ins, and the timers and ports of nearly every board |
| `sec.py`, `core.py` | run the SEC code and the PEI core of an image |
| `pei.py`, `dxe.py`, `smm.py` | run a single module with the services of its phase. `tables.py`, `events.py`, `handles.py`, `runtime.py`, `provided.py` and `hobs.py` are parts of the DXE phase, and `smm.py` builds on `dxe.py` |
| `needed.py`, `depex.py` | find the drivers that a driver depends on, and run them before it |
| `missing.py` | finds the register values that SEC code needs to go on |
| `changed.py`, `compare.py` | run the changed copies of an image, and say what is different |
| `loader.py`, `flash.py`, `volumes.py` | load modules, put the image below 4 GB, and find volumes, files and sections in it |
| `tree.py`, `utef*.py` | read the tree of an image that UEFIExtract writes, and read and write UTEF |
| `report.py`, `sec_report.py`, `core_report.py` | print results, as text and as streams |
| `guids.py`, `guids.csv`, `statuses.py` | names. `guids.csv` is a copy of UEFITool's `common/guids.csv` |

## How it finds its way without a board

**SEC code that waits.** `missing.py` runs the code again and again, and gives one register after another that has no
value 80h or FFFFFFFFh, the bit by which much hardware says that it is ready, or all bits. The try that runs the most
different code stays, and the next register is looked for on top of it, up to three. The search takes half of the time
for all runs at most.

**Modules that wait.** `core.find_setup()` runs the original until most of its modules start:

1. The PEI core starts with what the SEC code left. If it gets no memory, or fewer modules than a first look with a
   made-up handoff has, that one is tried too, in the form that the core takes.
2. A module that a run ends in is left out, and returns 0 at once from then on. If others need it, it is put back, and
   the module that called it goes. The addresses on the stack say which one that is.
3. The module that makes the memory work is replaced by a stand-in.
4. The best of all tries stays, not the last one. Each of them gets 40 seconds at most.

**Drivers that a driver depends on.** `needed.py` takes the expression of the driver, and for each protocol the drivers
that contain its GUID. It runs one after another until one has installed the protocol. Those of the a priori file come
first, and for an SMM driver DXE drivers come before other SMM drivers. No driver runs twice.

**Time.** The clock goes on only when code looks at it, so two runs give the same result. A module that runs for more
than a second starts again with more time (`machine.with_patience()`).

**Changed images.** The original decides how the board starts, which modules are left out and which guess is needed, as
no board asks the image for that. A changed image that hangs has to show it.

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

- `image` and `module` are bytes.
- `call()` calls a function of a PPI or protocol that the module installed, by its number in the interface. Its
  arguments are numbers. It raises `ValueError` for a protocol that an SMM driver installed inside SMM.
- `runner.interface(guid)` is the address of the interface itself, which many functions want.
- `runner.machine.allocate(size)` and `runner.machine.write(address, data)` put data into memory.
- `close()` frees the memory of the emulated machine, which is a lot.
- **Values can be functions.** That of a port, an MSR or a register in memory gets what the module writes, or `None` for
  a read, and returns what is read. A stand-in can be a function of the number of the called function and its arguments.
  A module that starts again with more time calls them for the runs before too, which don't count.
- `calls` in the result of a driver, `Called` in its output, counts how often the first instruction of a function runs.
  A function that begins with a loop back to its start is counted for each turn.

### SMI handlers

`runner.smi(which, buffer=b'', registers=None)` of an `smm.Smm` calls its handlers after `run()`, as `--smi` does. It
raises `ValueError` if no handler is registered for `which`, and else returns an `Smi`:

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
