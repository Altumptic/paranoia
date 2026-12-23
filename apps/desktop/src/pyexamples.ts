// Python console examples. Scripts run in the user's own CPython with the `paranoia`
// module; IDAPython names (idc, idautils, ida_bytes, …) work for common calls.

import type { Key } from "./i18n";

export const PY_EXAMPLES: { title: string; titleKey: Key; code: string }[] = [
  {
    title: "Unnamed functions (IDAPython style)",
    titleKey: "ex.py.0",
    code: `import idautils, idc

count = 0
for ea in idautils.Functions():
    name = idc.get_func_name(ea)
    if name.startswith("sub_"):
        count += 1
        if count <= 20:
            print(hex(ea), name)
print(count, "unnamed functions")
`,
  },
  {
    title: "Who calls an import",
    titleKey: "ex.py.1",
    code: `import idautils

target = "CreateFileW"
for imp in info()["imports"]:
    if imp["name"] == target:
        for x in idautils.XrefsTo(imp["address"]):
            print(hex(x.frm), x.type, x.function)
`,
  },
  {
    title: "Pseudocode of the function at the cursor",
    titleKey: "ex.py.2",
    code: `print(decompile(here()))
`,
  },
  {
    title: "Hash functions with hashlib",
    titleKey: "ex.py.3",
    code: `import hashlib

for f in functions()[:25]:
    data = get_bytes(f["address"], f["size"]) or b""
    print(f"{f['address']:#x}  {hashlib.sha256(data).hexdigest()[:16]}  {f['name']}")
`,
  },
  {
    title: "Rename functions that reference a string",
    titleKey: "ex.py.4",
    code: `# Names functions after the first "Error: …" string they use.
for s in strings():
    if not s["value"].startswith("Error"):
        continue
    for x in XrefsTo(s["address"]):
        f = call("functionAt", va=x.frm)
        if f and f["name"].startswith("sub_"):
            name = "err_" + "".join(c if c.isalnum() else "_" for c in s["value"][7:30])
            set_name(f["address"], name)
            print(hex(f["address"]), "->", name)
`,
  },
  {
    title: "Count instructions by mnemonic",
    titleKey: "ex.py.5",
    code: `from collections import Counter

ea = here()
counts = Counter(text.split()[0] for _, text in disasm(ea, 300))
for m, n in counts.most_common(12):
    print(f"{m:10} {n}")
`,
  },
];
