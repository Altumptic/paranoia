# C++ classes

Terrako reads the classes of a C++ program from what the compiler leaves in it, and uses them in the function list, the listing, the names list and `paranoia classes`.

## What it reads

**MSVC (PE, x86 and x64).** Programs built with MSVC's run-time type information (`/GR`, on by default) keep, for every polymorphic class, a type descriptor with the decorated name (`.?AVWidget@ns@@`), a complete object locator for each virtual table and a class hierarchy descriptor that lists the bases. Terrako finds these by their own structure, so a stripped binary keeps its class names, its virtual tables and its inheritance. From them:

- each class gets its readable name (`ns::Widget`, templates such as `Box<int>` through the demangler) and its base classes, nearest first as the compiler lists them;
- each virtual table is named (`Widget::vftable`; a secondary table under multiple inheritance carries its offset, `Tracked::vftable_10`);
- every function in a table becomes a function, even when nothing calls it directly, and one without a better name (symbol, signature, your own) is named after the most basic class whose table holds it: `Widget::vfunc_2` is slot 2, `Tracked::vfunc_10_0` is slot 0 of the table at offset 0x10.

**Itanium (GCC, Clang: ELF and Mach-O).** Classes come from `vtable for X` symbols where the binary keeps them. A stripped Itanium binary keeps its type names but not those symbols, and its table pointers are filled in by relocations the loader does not apply yet, so no classes are listed for it.

```bash
paranoia classes sample.exe
paranoia --json classes sample.exe
```

## How it is checked

[`crates/paranoia-core/tests/cpp_classes.rs`](../crates/paranoia-core/tests/cpp_classes.rs) builds [`tests/data/classes.cpp`](../crates/paranoia-core/tests/data/classes.cpp) (single, multiple and template inheritance, an abstract base, a namespace) with clang for Windows x64 and x86, stripped and with a PDB, and with the host's C++ compiler. On the stripped builds every class, its bases and both tables of the class with two polymorphic bases must be found, and every slot must be a function. With the PDB loaded, the class each virtual function is named after must be the class the PDB says defines it: on both targets every compared function agrees. CI runs the test on every push (the `cpp-classes` job).

## Limits

- Tested on programs built by clang with the MSVC ABI, not yet on binaries built by Microsoft's own compiler; the structures are the same, but real programs have more of them (virtual inheritance, COM interfaces, classes with `__declspec(novtable)`).
- A class whose table the optimiser removed (an abstract class nothing instantiates, for example) is listed only as a base of others.
- Methods are named by slot, not by their source name: RTTI does not carry method names.
- No class layout (member offsets and types) is recovered, and the pseudocode does not yet turn calls through a table into `obj->vfunc_2()`.
- Stripped Itanium binaries (most Linux and macOS C++ programs) get no classes yet.
