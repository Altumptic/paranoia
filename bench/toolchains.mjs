// Function discovery and naming on binaries built by different compilers. On Windows it builds with MSVC
// (ground truth: the linker map; names: the PDB beside the program; "stripped": the program without it).
//
//   node bench/toolchains.mjs --cli target/release/paranoia [--out bench/results/toolchains-<os>.json] [--min 0.8]
//
// bench/corpus/src/toolchain.c (gcc, clang) and toolchain.rs (rustc) hold the functions named tc_*. Each compiler builds
// them at two optimisation levels. The ground truth is the symbol table of the unstripped binary (`nm`), nothing the
// tool produced. Two things are measured:
//   * discovery: the tool opens the STRIPPED binary; how many of the tc_* entry points are among its functions;
//   * naming: the tool opens the UNSTRIPPED binary; how many tc_* names it reproduces.
// The image base can differ between `nm` and the tool, so the offset is taken from the named functions of the
// unstripped binary and applied to the stripped one. A compiler that is not installed is reported as skipped.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name, fallback) => {
    const k = args.indexOf(`--${name}`);
    return k >= 0 ? args[k + 1] : fallback;
};
const cli = opt('cli', path.join(root, 'target', 'release', 'paranoia'));
const outFile = opt('out', null);
const minRecall = Number(opt('min', '0'));
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'toolchains-'));

const run = (cmd, argv, o = {}) => spawnSync(cmd, argv, { encoding: 'utf8', maxBuffer: 1 << 28, ...o });
const has = (cmd) => run(cmd, ['--version']).status === 0;
const src = (f) => path.join(root, 'bench', 'corpus', 'src', f);

const windows = process.platform === 'win32';
const builds = [];

/** The batch file that sets up the MSVC environment, if Visual Studio is installed. */
const vcvars = () => {
    const vswhere = path.join(process.env['ProgramFiles(x86)'] || '', 'Microsoft Visual Studio', 'Installer', 'vswhere.exe');
    if (!fs.existsSync(vswhere)) return null;
    const found = run(vswhere, ['-latest', '-products', '*', '-property', 'installationPath']).stdout.trim();
    const bat = path.join(found, 'VC', 'Auxiliary', 'Build', 'vcvars64.bat');
    return found && fs.existsSync(bat) ? bat : null;
};

if (windows) {
    const bat = vcvars();
    if (!bat) {
        builds.push({ id: 'msvc', skipped: 'MSVC is not installed' });
    } else {
        for (const [id, flags] of [['Od', '/Od'], ['O2', '/O2'], ['O2-calls', '/O2 /DNOTABLE']]) {
            builds.push({ id: `msvc-${id}`, version: 'MSVC x64', msvc: { bat, flags } });
        }
    }
}

/** Builds with MSVC: the program, its PDB and its map in a directory of their own. */
const buildMsvc = (b, exe) => {
    const dir = path.dirname(exe);
    const script = path.join(dir, 'build.bat');
    fs.writeFileSync(
        script,
        `@call "${b.msvc.bat}" >nul\r\n@cl /nologo ${b.msvc.flags} /Zi /Fe:"${exe}" /Fm:"${exe}.map" "${src('toolchain.c')}" /link /DEBUG /OPT:NOREF /OPT:NOICF\r\n`,
    );
    return run('cmd', ['/c', script], { cwd: dir });
};

for (const cc of windows ? [] : ['gcc', 'clang']) {
    if (!has(cc)) {
        builds.push({ id: cc, skipped: `${cc} is not installed` });
        continue;
    }
    const version = run(cc, ['--version']).stdout.split('\n')[0];
    for (const level of ['O0', 'O2']) {
        builds.push({ id: `${cc}-${level}`, version, cmd: cc, argv: [`-${level}`, '-g0', '-o', '{out}', src('toolchain.c')] });
    }
    // the same functions with nothing pointing at them: only the calls tell where they are
    builds.push({ id: `${cc}-O2-calls`, version, cmd: cc, argv: ['-O2', '-g0', '-DNOTABLE', '-o', '{out}', src('toolchain.c')] });
}
if (!windows && has('rustc')) {
    const version = run('rustc', ['--version']).stdout.trim();
    for (const [name, level] of [['O0', '0'], ['O3', '3']]) {
        builds.push({
            id: `rustc-${name}`,
            version,
            cmd: 'rustc',
            argv: ['-C', `opt-level=${level}`, '-C', 'debuginfo=0', '-C', 'panic=abort', '-o', '{out}', src('toolchain.rs')],
        });
    }
} else if (!windows) {
    builds.push({ id: 'rustc', skipped: 'rustc is not installed' });
}

const inventory = (file) => {
    const r = run(cli, ['query', file, 'inventory']);
    if (r.status !== 0) throw new Error(`paranoia query failed on ${file}: ${(r.stderr || '').slice(-400)}`);
    return JSON.parse(r.stdout).result.functions.map((f) => ({ address: BigInt(f.address), name: String(f.name) }));
};

const groundTruth = (file) => {
    if (windows) {
        // " 0001:00000010       tc_add                     0000000140001010 f   toolchain.obj"
        const out = new Map();
        for (const line of fs.readFileSync(`${file}.map`, 'utf8').split('\n')) {
            const m = /^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(tc_\w+)\s+([0-9a-fA-F]{16})\s+f/.exec(line);
            if (m) out.set(m[1], BigInt('0x' + m[2]));
        }
        return out;
    }
    const nm = run('nm', [file]);
    const out = new Map();
    for (const line of nm.stdout.split('\n')) {
        const m = /^([0-9a-fA-F]+)\s+[Tt]\s+_?(tc_\w+)$/.exec(line.trim());
        if (m) out.set(m[2], BigInt('0x' + m[1]));
    }
    return out;
};

const results = [];
for (const b of builds) {
    if (b.skipped) {
        results.push({ id: b.id, skipped: b.skipped });
        continue;
    }
    const dir = path.join(work, b.id);
    fs.mkdirSync(path.join(dir, 'stripped'), { recursive: true });
    const exe = path.join(dir, b.id + (windows ? '.exe' : ''));
    const built = b.msvc ? buildMsvc(b, exe) : run(b.cmd, b.argv.map((a) => a.replace('{out}', exe)));
    if (built.status !== 0 || !fs.existsSync(exe)) {
        results.push({ id: b.id, error: `build failed: ${(built.stderr || built.stdout || '').slice(-300)}` });
        continue;
    }
    const truth = groundTruth(exe);
    const stripped = path.join(dir, 'stripped', path.basename(exe));
    fs.copyFileSync(exe, stripped);
    if (!windows) run('strip', process.platform === 'darwin' ? ['-x', stripped] : [stripped]);
    try {
        const named = inventory(exe);
        const byName = new Map(named.map((f) => [f.name.replace(/^_/, ''), f.address]));
        const deltas = [...truth].filter(([n]) => byName.has(n)).map(([n, a]) => byName.get(n) - a);
        deltas.sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
        const delta = deltas.length ? deltas[deltas.length >> 1] : 0n;
        const namedHits = [...truth.keys()].filter((n) => byName.has(n)).length;
        // the program records where its PDB is: take it away before looking at the copy without one
        for (const f of fs.readdirSync(dir)) if (f.endsWith('.pdb')) fs.rmSync(path.join(dir, f));
        const found = new Set(inventory(stripped).map((f) => f.address));
        const missed = [...truth].filter(([, a]) => !found.has(a + delta)).map(([n]) => n);
        results.push({
            id: b.id,
            version: b.version,
            truth: truth.size,
            discovered: truth.size - missed.length,
            recall: truth.size ? (truth.size - missed.length) / truth.size : 0,
            named: namedHits,
            naming: truth.size ? namedHits / truth.size : 0,
            missed,
        });
    } catch (e) {
        results.push({ id: b.id, error: String(e.message || e) });
    }
}

const pct = (x) => (100 * x).toFixed(1) + ' %';
console.log('| Build | Functions | Found stripped | Names kept | Missed |');
console.log('| --- | --- | --- | --- | --- |');
for (const r of results) {
    if (r.skipped || r.error) console.log(`| ${r.id} | | | | ${r.skipped || r.error} |`);
    else console.log(`| ${r.id} | ${r.truth} | ${r.discovered} (${pct(r.recall)}) | ${r.named} (${pct(r.naming)}) | ${r.missed.join(', ') || '-'} |`);
}
if (outFile) {
    const json = { schema: 'terrako-toolchains/1', host: `${os.platform()}-${os.arch()}`, results: results.map((r) => ({ ...r })) };
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    fs.writeFileSync(outFile, JSON.stringify(json, null, 2) + '\n');
}
const measured = results.filter((r) => !r.skipped);
const failed = measured.filter((r) => r.error || r.recall < minRecall);
if (failed.length || !measured.length) {
    console.error('below the minimum, or nothing measured:', failed.map((r) => r.id).join(', '));
    process.exit(1);
}
