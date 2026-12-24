# UEFIEmulator

Runs single UEFI modules on an emulated processor, and tells what they did. It is made for looking into a module
without a board: a PEI module, a DXE driver, or an SMM driver with the SMI handlers it registers.

It doesn't start a whole firmware or an operating system. QEMU does that.

Nothing works yet.
