function scanQuoted(s, start) {
    const q = s[start];
    for(let i = start + 1; i < s.length; i++){
        const c = s[i];
        if (c === "\\" && q !== "`") i++;
        else if (c === q) {
            if (s[i + 1] === q) {
                i++;
                continue;
            }
            return i + 1;
        }
    }
    return s.length;
}
const skipLine = (s, i)=>{
    const j = s.indexOf("\n", i);
    return j < 0 ? s.length : j;
};
const skipBlock = (s, i)=>{
    const j = s.indexOf("*/", i + 2);
    return j < 0 ? s.length : j + 2;
};
const dashComment = (s, i)=>{
    if (!s.startsWith("--", i)) return false;
    if (i + 2 >= s.length) return true;
    const c = s.charCodeAt(i + 2);
    return c <= 0x20 || c === 0x7f;
};
export function hasExecutableComment(s) {
    for(let i = 0; i < s.length;){
        const c = s[i];
        if (c === "'" || c === '"' || c === "`") i = scanQuoted(s, i);
        else if (c === "-" && dashComment(s, i)) i = skipLine(s, i);
        else if (c === "#") i = skipLine(s, i);
        else if (s.startsWith("/*", i)) {
            if (s.startsWith("/*!", i) || /^\/\*M!/i.test(s.slice(i, i + 4))) return true;
            i = skipBlock(s, i);
        } else i++;
    }
    return false;
}
function parseDelimiter(s) {
    const m = /^delimiter[ \t]+([^\r\n]+)/i.exec(s);
    const d = m?.[1]?.trim();
    return m && d ? {
        delim: d,
        skip: m[0].length
    } : undefined;
}
export function splitSql(script, keepHints = false) {
    const out = [];
    let buf = "";
    let delim = ";";
    const flush = ()=>{
        const t = buf.trim();
        if (t) out.push(t);
        buf = "";
    };
    for(let i = 0; i < script.length;){
        if (buf.trim() === "") {
            const d = parseDelimiter(script.slice(i));
            if (d) {
                delim = d.delim;
                buf = "";
                i += d.skip;
                continue;
            }
        }
        const c = script[i];
        if (c === "'" || c === '"' || c === "`") {
            const j = scanQuoted(script, i);
            buf += script.slice(i, j);
            i = j;
        } else if (c === "-" && dashComment(script, i)) i = skipLine(script, i);
        else if (c === "#") i = skipLine(script, i);
        else if (c === "/" && script.startsWith("/*", i)) {
            const j = skipBlock(script, i);
            const keep = script.startsWith("/*!", i) || /^\/\*M!/i.test(script.slice(i, i + 4)) || keepHints && script.startsWith("/*+", i);
            buf += keep ? script.slice(i, j) : " ";
            i = j;
        } else if (script.startsWith(delim, i)) {
            flush();
            i += delim.length;
        } else {
            buf += c;
            i++;
        }
    }
    flush();
    return out;
}
export function stripLiterals(s, idents = "keep") {
    let b = "";
    for(let i = 0; i < s.length;){
        const c = s[i];
        if (c === "'" || c === '"') {
            b += " ";
            i = scanQuoted(s, i);
        } else if (c === "`") {
            const j = scanQuoted(s, i);
            b += idents === "mask" ? " ` " : ` ${s.slice(i + 1, Math.max(j - 1, i + 1)).replaceAll("``", "`")} `;
            i = j;
        } else if (c === "-" && dashComment(s, i)) i = skipLine(s, i);
        else if (c === "#") i = skipLine(s, i);
        else if (c === "/" && s.startsWith("/*", i)) {
            b += " ";
            i = skipBlock(s, i);
        } else {
            b += c;
            i++;
        }
    }
    return b;
}
export function firstWord(stmt) {
    let s = stmt.replace(/^[\s(]+/, "");
    while(s.startsWith("/*")){
        const end = s.indexOf("*/");
        if (end < 0) return "";
        s = s.slice(end + 2).replace(/^[\s(]+/, "");
    }
    return (/^[A-Za-z_]+/.exec(s)?.[0] ?? "").toLowerCase();
}
function wordsOf(bare) {
    const out = [];
    for (const m of bare.matchAll(/[a-z0-9_$\u0080-\uffff]+/g)){
        const w = /^[0-9]/.test(m[0]) ? m[0].replace(/^[0-9]+(?:e[0-9]+)?/, "") : m[0];
        if (w) out.push({
            w,
            call: bare[(m.index ?? 0) + m[0].length] === "("
        });
    }
    return out;
}
const READ_HEADS = new Set([
    "select",
    "show",
    "desc",
    "describe",
    "explain",
    "values",
    "table",
    "help"
]);
const WRITE_WORDS = [
    "insert",
    "update",
    "delete",
    "replace",
    "merge",
    "create",
    "drop",
    "alter",
    "truncate",
    "grant"
];
const ALSO_FUNCTIONS = new Set([
    "insert",
    "replace"
]);
const SIDE_EFFECT_CALL = /(?<![a-z0-9_$])(get_lock|release_lock|release_all_locks|sleep|benchmark|load_file|master_pos_wait|source_pos_wait|wait_for_executed_gtid_set|wait_until_sql_thread_after_gtids|sys_exec|sys_eval|nextval|setval)\s*\(/;
const CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
export function readOnlyProblem(stmt) {
    if (CONTROL.test(stmt)) return "control characters are not allowed in read-only queries (write the SQL with plain spaces, tabs and newlines)";
    if (hasExecutableComment(stmt)) return "executable comments (/*! ... */) are not allowed in read-only queries: the server runs what is inside them";
    const head = firstWord(stmt);
    const bare = stripLiterals(stmt, "mask").toLowerCase();
    const words = wordsOf(bare);
    const has = (k)=>words.some((x)=>x.w === k);
    const writeWord = ()=>WRITE_WORDS.find((k)=>words.some((x)=>x.w === k && !(x.call && ALSO_FUNCTIONS.has(k))));
    if (head === "with") {
        const w = writeWord();
        if (w) return `WITH ... ${w.toUpperCase()} changes data`;
    } else if (!READ_HEADS.has(head)) {
        return `${head ? head.toUpperCase() : "this statement"} is not a read-only statement (allowed: SELECT, SHOW, DESC, EXPLAIN, VALUES, TABLE, WITH ... SELECT)`;
    }
    if ((head === "explain" || head === "desc" || head === "describe") && has("analyze")) {
        const w = writeWord();
        if (w) return `EXPLAIN ANALYZE really runs the statement, and ${w.toUpperCase()} changes data (plain EXPLAIN is fine)`;
    }
    if (bare.includes(";")) return "one statement per query here (a ; is left inside this one)";
    if (has("into")) return "SELECT ... INTO is not allowed in read-only queries";
    for(let i = 0; i + 1 < words.length; i++){
        const [a, b] = [
            words[i]?.w,
            words[i + 1]?.w
        ];
        const shareMode = a === "lock" && b === "in" && words[i + 2]?.w === "share";
        if (a === "for" && (b === "update" || b === "share") || shareMode) return "locking reads (FOR UPDATE / FOR SHARE) are not allowed in read-only queries";
    }
    const kept = stripLiterals(stmt, "keep").toLowerCase();
    const fn = SIDE_EFFECT_CALL.exec(kept)?.[1];
    if (fn) return `${fn.toUpperCase()}() is not allowed in read-only queries (it takes locks, stalls the connection, reads server files or moves a sequence)`;
    if (/(?<![a-z0-9_$])last_insert_id\s*\(\s*[^)\s]/.test(kept)) return "LAST_INSERT_ID(expr) sets session state; not allowed in read-only queries";
    if (/(?<![a-z0-9_$])next\s+value\s+for(?![a-z0-9_$])/.test(kept)) return "NEXT VALUE FOR moves a sequence; not allowed in read-only queries";
    return undefined;
}
export function qualifiedDatabases(stmt) {
    const s = stripLiterals(stmt).replace(/\s*\.\s*/g, ".");
    const tokens = s.match(/[A-Za-z0-9_$-][A-Za-z0-9_$.-]*/g) ?? [];
    const out = [];
    const kw = new Set([
        "from",
        "join",
        "into",
        "update",
        "table"
    ]);
    for(let i = 0; i + 1 < tokens.length; i++){
        if (!kw.has(tokens[i].toLowerCase())) continue;
        const next = tokens[i + 1];
        const dot = next.indexOf(".");
        if (dot <= 0 || /^[0-9]/.test(next)) continue;
        out.push(next.slice(0, dot));
    }
    return out;
}
const SYSTEM_DBS = new Set([
    "information_schema",
    "performance_schema",
    "sys",
    "mysql"
]);
export function crossDatabaseProblem(stmt, bound) {
    if (!bound) return undefined;
    for (const db of qualifiedDatabases(stmt)){
        const low = db.toLowerCase();
        if (low !== bound.toLowerCase() && !SYSTEM_DBS.has(low)) return `this connection is bound to database "${bound}"; "${db}." is not allowed`;
    }
    return undefined;
}
export const quoteIdent = (name)=>`\`${name.replaceAll("`", "``")}\``;
export const quoteString = (s)=>`'${s.replaceAll("\\", "\\\\").replaceAll("'", "''").replaceAll("\0", "\\0")}'`;
