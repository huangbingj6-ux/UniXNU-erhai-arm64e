#!/usr/bin/env python3
"""Inject numbered on-screen diagnostics at each EFI_BAD_BUFFER_SIZE return in
the DarwinBoot sources the EDK2 build actually compiles (tree/drivers/DarwinBoot).
Uses line-oriented insertion keyed on unique anchor substrings."""
from pathlib import Path
import sys

root = Path(sys.argv[1])  # tree/drivers/DarwinBoot/DarwinBootPkg/Driver
c = root / 'DarwinBoot.c'
lines = c.read_text(encoding='utf-8').split('\n')

# DiagDraw is defined later (line ~500); #1 diagnostic at ~116 needs a prototype.
# Insert a forward declaration right after the last #include line.
# Put the prototype at the very top, before any use (including #1 at ~116).
lines.insert(1, 'VOID DiagDraw (CONST CHAR16 *Text, UINTN Row);')

def find_line(sub):
    hits = [i for i, l in enumerate(lines) if sub in l]
    print(f'anchor {sub!r}: {len(hits)} hit(s)')
    return hits[0] if len(hits) >= 1 else None

# Each: (anchor substring, marker id, the DiagDraw line to insert AFTER anchor)
inserts = [
    ('DARWINBOOT: %s attr %lx size %lu limit %lu',
     '#1 BADBUF',
     '    { CHAR16 _d[160]; UnicodeSPrint (_d, sizeof (_d), L"#1 BADBUF file %s size=%lu limit=%lu attr=%lx", Path, (UINT64)Info->FileSize, (UINT64)Limit, (UINT64)Info->Attribute); DiagDraw (_d, 1); }'),
    ('DARWINBOOT: ramdisk layout rejected',
     '#2 BADBUF',
     '    { CHAR16 _d[160]; UnicodeSPrint (_d, sizeof (_d), L"#2 BADBUF ramdisk size=%lu ptr=%lu exp=%lu", (UINT64)Request->RamdiskSize, (UINT64)(UINTN)Request->Ramdisk, (UINT64)RamdiskExpandedSize); DiagDraw (_d, 2); }'),
    ('DARWINBOOT: boot args rejected',
     '#3 BADBUF',
     '    { CHAR16 _d[160]; UnicodeSPrint (_d, sizeof (_d), L"#3 BADBUF bootargs idx=%lu", (UINT64)Index); DiagDraw (_d, 3); }'),
    ('DARWINBOOT: used %lu window %lu',
     '#4 BADBUF',
     '    { CHAR16 _d[200]; UnicodeSPrint (_d, sizeof (_d), L"#4 BADBUF used=%lu win=%lu kern=%lu rd=%lu", (UINT64)Used, (UINT64)WindowSize, (UINT64)(Kernel.End - Kernel.Base), (UINT64)RamdiskBytes); DiagDraw (_d, 4); }'),
]

# insert bottom-up so earlier indices stay valid
valid = [(find_line(a), a, d) for a, m, d in inserts]
for i, anchor, diagline in sorted([v for v in valid if v[0] is not None], key=lambda x: -x[0]):
    lines.insert(i + 1, diagline)
missing = [a for i, a, d in valid if i is None]
if missing:
    print('MISSING anchors (no diag inserted):', missing)

c.write_text('\n'.join(lines), encoding='utf-8', newline='\n')
print('patched DarwinBoot.c with 4 numbered diagnostics')

# PackedRamdisk.h: add a numbered on-screen note is not possible (no DiagDraw here),
# but #2 in DarwinBoot.c already prints the ramdisk size/pointer that RamdiskLayout saw.
