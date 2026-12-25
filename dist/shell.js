export function shellQuote(s) {
    if (s.includes("\0")) throw new Error("argument contains NUL");
    if (s !== "" && /^[A-Za-z0-9_\/.,:=@%+-]+$/.test(s) && !s.startsWith("-")) return s;
    return `'${s.replaceAll("'", `'\\''`)}'`;
}
export function joinArgv(argv) {
    return argv.map(shellQuote).join(" ");
}
export function wrapRemote(script, o) {
    const t = Math.max(1, Math.floor(o.timeout));
    const n = Math.max(1, Math.floor(o.maxBytes)) + 1;
    const sh = o.bash ? "$(command -v bash || echo sh)" : "sh";
    const gentle = o.gentle !== false;
    const inner = [
        "P=",
        `command -v timeout >/dev/null 2>&1 && P="timeout -k 2 ${t}"`,
        ...gentle ? [
            'command -v nice >/dev/null 2>&1 && P="$P nice -n 19"',
            'command -v ionice >/dev/null 2>&1 && P="$P ionice -c3"'
        ] : [],
        `{ ${gentle ? "LC_ALL=C " : ""}$P ${sh} -c ${shellQuote(`: __dm__\n${script}`)} </dev/null 2>&1; echo "__dm_exit=$?" >&2; } | head -c ${n}`
    ].join("; ");
    return `sh -c ${shellQuote(inner)}`;
}
export function readExit(stderr) {
    const m = /__dm_exit=(\d+)\s*$/.exec(stderr);
    if (!m) return {
        code: undefined,
        rest: stderr.trim()
    };
    return {
        code: Number(m[1]),
        rest: stderr.slice(0, m.index).trim()
    };
}
