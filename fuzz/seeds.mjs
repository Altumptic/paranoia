// Writes a small seed corpus for the fuzz targets into the directory given as the first argument.
// Nothing here is downloaded: the seeds are files the system already has and files made below.
//
//   node fuzz/seeds.mjs fuzz/corpus
import fs from 'node:fs';
import path from 'node:path';

const out = process.argv[2];
if (!out) {
    console.error('usage: node fuzz/seeds.mjs <corpus-dir>');
    process.exit(2);
}
const repo = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const dir = (name) => {
    const d = path.join(out, name);
    fs.mkdirSync(d, { recursive: true });
    return d;
};
const write = (name, file, bytes) => fs.writeFileSync(path.join(dir(name), file), bytes);
// The raw and sidecar targets read their first byte as a selector.
const pick = (n, body) => Buffer.concat([Buffer.from([n]), Buffer.from(body)]);

// load: executables of the host system (small ones first; the target caps the size anyway).
for (const p of ['/usr/bin/true', '/bin/true', '/usr/bin/env', '/bin/ls', 'C:/Windows/System32/whoami.exe']) {
    try {
        write('load', path.basename(p), fs.readFileSync(p));
    } catch {
        // Not on this system.
    }
}

// raw: a Cortex-M image (vector table, a reset handler that returns), as a flat binary, Intel HEX and S-record.
const words = [0x20001000, 0x08000011, 0x08000011, 0x08000011];
const image = Buffer.alloc(0x40);
words.forEach((w, i) => image.writeUInt32LE(w, i * 4));
Buffer.from([0x00, 0x20, 0x70, 0x47]).copy(image, 0x10); // movs r0, #0; bx lr
const record = (bytes) => bytes.reduce((a, b) => a + b, 0);
const hex2 = (n) => n.toString(16).toUpperCase().padStart(2, '0');
let ihex = ':020000040800F2\n';
for (let i = 0; i < image.length; i += 16) {
    const data = [...image.subarray(i, i + 16)];
    const body = [data.length, (i >> 8) & 0xff, i & 0xff, 0, ...data];
    ihex += ':' + body.map(hex2).join('') + hex2((0x100 - (record(body) & 0xff)) & 0xff) + '\n';
}
ihex += ':00000001FF\n';
let srec = 'S00600004844521B\n';
for (let i = 0; i < image.length; i += 16) {
    const data = [...image.subarray(i, i + 16)];
    const addr = 0x08000000 + i;
    const body = [data.length + 5, addr >>> 24, (addr >> 16) & 0xff, (addr >> 8) & 0xff, addr & 0xff, ...data];
    srec += 'S3' + body.map(hex2).join('') + hex2(~record(body) & 0xff) + '\n';
}
srec += 'S70508000000F2\n';
write('raw', 'thumb.bin', pick(3, image));
write('raw', 'thumb.hex', pick(3, ihex));
write('raw', 'arm64.srec', pick(4, srec));
write('raw', 'x86-64.bin', pick(1, [0x55, 0x48, 0x89, 0xe5, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3]));

// Two functions, the first calling the second, for the other lifters. The byte modulo 11 picks the CPU, and 128 or more flips the byte order.
const code = (words, big) => {
    const b = Buffer.alloc(words.length * 4);
    words.forEach((w, i) => (big ? b.writeUInt32BE(w, i * 4) : b.writeUInt32LE(w, i * 4)));
    return b;
};
const mips = [0x27bdffe0, 0xafbf001c, 0x0e000008, 0x2404004d, 0x8fbf001c, 0x03e00008, 0x27bd0020, 0, 0xac850004, 0x03e00008, 0x24820001];
const ppc = [0x9421fff0, 0x7c0802a6, 0x90010014, 0x3860004d, 0x48000015, 0x80010014, 0x7c0803a6, 0x38210010, 0x4e800020, 0x94830008, 0x4e800020];
const riscv = [0xff010113, 0x00112423, 0x04d00513, 0x010000ef, 0x00812083, 0x01010113, 0x00008067, 0x00b52223, 0x00150513, 0x00008067];
write('raw', 'mipsel.bin', pick(5, code(mips, false)));
write('raw', 'mips.bin', pick(137, code(mips, true)));
write('raw', 'mips64.bin', pick(138, code(mips, true)));
write('raw', 'ppc.bin', pick(7, code(ppc, true)));
write('raw', 'ppc64le.bin', pick(140, code(ppc, false)));
write('raw', 'riscv32.bin', pick(9, code(riscv, false)));
write('raw', 'riscv64.bin', pick(10, code(riscv, false)));

// sidecar: 0 PDB (only its magic: no PDB is made here), 1 FLIRT .sig, 2 .pat, 3 SVD, 4 C types.
write('sidecar', 'pdb', pick(0, 'Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0'));
write('sidecar', 'sig', pick(1, 'IDASGN\x0a'));
const pat = fs.readFileSync(path.join(repo, 'sigs', 'musl_x64.pat'), 'latin1').split('\n').slice(0, 40).join('\n');
write('sidecar', 'pat', pick(2, pat + '\n---\n'));
write(
    'sidecar',
    'svd',
    pick(
        3,
        '<?xml version="1.0"?><device><name>X</name><peripherals><peripheral><name>GPIOA</name>' +
            '<baseAddress>0x40020000</baseAddress><registers><register><name>ODR</name><addressOffset>0x14</addressOffset>' +
            '<size>32</size><fields><field><name>OD0</name><bitOffset>0</bitOffset><bitWidth>1</bitWidth></field></fields>' +
            '</register></registers></peripheral></peripherals></device>',
    ),
);
write('sidecar', 'types', pick(4, 'typedef struct { DWORD a; WORD b; BYTE c[2]; char *p; } T; enum E { A = 1 }; union U { int x; float y; };'));
console.log(`seeds written to ${out}`);
