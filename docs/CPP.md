# C++ classes

Terrako reads the classes of a C++ program from what the compiler leaves in it, and uses them in the function list, the listing, the pseudocode, the names list, the class list of the app (menu View → List: C++ classes) and `paranoia classes`.

## What it reads

**MSVC (PE, x86 and x64).** Programs built with MSVC's run-time type information (`/GR`, on by default) keep, for every polymorphic class, a type descriptor with the decorated name (`.?AVWidget@ns@@`), a complete object locator for each virtual table and a class hierarchy descriptor that lists the bases. Terrako finds these by their own structure, so a stripped binary keeps its class names, its virtual tables and its inheritance. From them:

- each class gets its readable name (`ns::Widget`, templates such as `Box<int>` through the demangler) and its base classes, nearest first as the compiler lists them;
- each virtual table is named (`Widget::vftable`; a secondary table under multiple inheritance carries its offset, `Tracked::vftable_10`);
- every function in a table becomes a function, even when nothing calls it directly, and one without a better name (symbol, signature, your own) is named after its class (below): `Widget::vfunc_2` is slot 2, `Tracked::vfunc_10_0` is slot 0 of the table at offset 0x10.

**Itanium (GCC, Clang: ELF and Mach-O).** Classes come from the `type_info` objects, whether or not the program is stripped; `vtable for X` symbols add the classes of code built without RTTI (`-fno-rtti`), which have no `type_info`. Each `type_info` object is found by its pointer to the mangled type name, which the demangler must accept; a single base adds a pointer to the base's `type_info`, several bases a count and an array, and a virtual table is `offset_to_top`, a pointer to a `type_info`, then the functions. In a position-independent file those pointers are zeros on disk and filled by relative relocations, which Terrako applies when it reads these tables (x86-64 and AArch64). Class names, bases, tables and virtual function names follow as for MSVC.

A virtual function is named after the most derived class that every class holding it inherits from (or is): a function in the tables of `Rect`, `Square` and `Tracked` belongs to `Rect`, and one shared by every shape belongs to their common base even when that base has no table of its own.

```bash
paranoia classes sample.exe
paranoia --json classes sample.exe
```

## How it is checked

[`crates/paranoia-core/tests/cpp_classes.rs`](../crates/paranoia-core/tests/cpp_classes.rs) builds [`tests/data/classes.cpp`](../crates/paranoia-core/tests/data/classes.cpp) (single, multiple and template inheritance, an abstract base, a namespace) three ways, and CI runs it on every push (the `cpp-classes` job):

- **MSVC ABI, clang for Windows x64 and x86.** On the stripped builds every class, its bases and both tables of the class with two polymorphic bases must be found, and every slot must be a function. With the PDB loaded, the class each virtual function is named after must be the class the PDB says defines it: on both targets every compared function agrees.
- **Itanium, stripped position-independent build of the host compiler.** Same classes, bases and tables; the owner of each virtual function is compared with the symbols of the unstripped twin. 10 of 11 agree; the eleventh is defined by an abstract base whose table the compiler left out, so no table shows who defines it (the test allows exactly that case).
- **Itanium with symbols.** The unstripped twin gives the same bases and both tables of `Tracked` as the stripped copy; a build with `-fno-rtti` gets its classes from `vtable for` symbols.

On a real program: Ubuntu 24.04's stripped `gdb` (GNU gdb 15.1, SHA-256 starting `3832cc070ae1716e`) gives 374 classes and 166 more functions (16 506 to 16 672) in 1.8 s, with hierarchies such as `process_stratum_target : target_ops, refcounted_object`. That run was not compared with debug information.

## Limits

- Tested on programs built by clang with the MSVC ABI, not yet on binaries built by Microsoft's own compiler; the structures are the same, but real programs have more of them (virtual inheritance, COM interfaces, classes with `__declspec(novtable)`).
- A class whose table the optimiser removed (an abstract class nothing instantiates, for example) is listed only as a base of others.
- Methods are named by slot, not by their source name: RTTI does not carry method names.
- Members are named by offset (`field_18`) and only the ones some analysed method reads or writes are listed; their types are a size, not the source type. A call through a table is written as `obj->vfunc_2()` when the class of the object is known: `this`, or an object whose table is stored in the same function. A pointer that arrives as an ordinary parameter stays `(*(…)(*a1 + 16))(…)` until you give it a type.
- Relative relocations are applied for x86-64 and AArch64 ELF only; a stripped position-independent 32-bit ELF or a Mach-O whose tables are filled by chained fixups gives no classes.
