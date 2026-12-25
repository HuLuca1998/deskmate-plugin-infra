import { clip, int, needOperate, OUT, openMysql, optStr, pick, reqStr, table, tool } from "./kit.js";
import { MysqlError } from "./mysql.js";
import { crossDatabaseProblem } from "./sql-scope.js";
import { quoteIdent, quoteString, readOnlyProblem, splitSql } from "./sql.js";
import { InputError } from "./types.js";
const CONN = {
    type: "string",
    description: "Database connection name (see infra_list). Optional if the project has only one database."
};
const MAX_STATEMENTS = 10;
export async function withMysql(env, c, role, seconds, fn, done) {
    const s = await openMysql(env, c, role);
    let killed;
    const timer = setTimeout(()=>{
        killed = killQuery(env, c, role, s.connectionId);
        void killed.finally(()=>s.destroy());
    }, seconds * 1000);
    let result;
    let failure;
    try {
        result = await fn(s);
    } catch (error) {
        failure = {
            error
        };
    } finally{
        clearTimeout(timer);
    }
    try {
        if (killed) {
            const stopped = await killed;
            const before = done?.() ?? "";
            throw new Error(`timed out after ${seconds}s; ${stopped ? "the running statement was killed on the server" : `the plugin could NOT confirm the running statement was stopped, it may still be running (connection id ${s.connectionId}: look at SHOW PROCESSLIST, stop it with KILL ${s.connectionId})`}. Add WHERE / LIMIT or use indexed columns.${before ? `\n\nBefore the timeout:\n${before}` : ""}`);
        }
        if (failure) throw failure.error;
        return result;
    } finally{
        await s.close();
    }
}
async function killQuery(env, c, role, id) {
    try {
        const k = await openMysql(env, c, role);
        let giveUp;
        try {
            await Promise.race([
                k.query(`KILL QUERY ${Math.floor(id)}`, {
                    maxRows: 1,
                    maxCell: 100,
                    maxBytes: 1000
                }),
                new Promise((_ok, fail)=>{
                    giveUp = setTimeout(()=>fail(new Error("no reply to KILL QUERY")), 5000);
                })
            ]);
            return true;
        } finally{
            clearTimeout(giveUp);
            k.destroy();
        }
    } catch  {
        return false;
    }
}
export function formatSets(sets) {
    return sets.map((r)=>{
        if (!r.columns.length) {
            const extra = [
                r.info,
                r.warnings ? `${r.warnings} warnings` : ""
            ].filter(Boolean).join("; ");
            return `OK, ${r.affectedRows ?? 0} rows affected${r.insertId ? `, last insert id ${r.insertId}` : ""}${extra ? ` (${extra})` : ""}`;
        }
        const t = table(r.columns.map((c)=>c.name), r.rows);
        const foot = r.truncated ? `(stopped after ${r.rows.length} rows; there are more. Add WHERE / LIMIT / aggregate.)` : `(${r.rows.length} row${r.rows.length === 1 ? "" : "s"})`;
        return `${t}\n${foot}`;
    }).join("\n\n");
}
const limitsOf = (rows, maxBytes)=>({
        maxRows: rows,
        maxCell: 2048,
        maxBytes
    });
const UNSAFE_MODES = [
    "NO_BACKSLASH_ESCAPES",
    "ANSI_QUOTES"
];
const COMBO_MODES = [
    "ANSI",
    "DB2",
    "MAXDB",
    "MSSQL",
    "ORACLE",
    "POSTGRESQL"
];
export function safeSqlMode(mode) {
    const parts = mode.split(",").map((m)=>m.trim().toUpperCase()).filter(Boolean);
    if (!parts.some((m)=>UNSAFE_MODES.includes(m))) return undefined;
    return parts.filter((m)=>!UNSAFE_MODES.includes(m) && !COMBO_MODES.includes(m)).join(",");
}
async function settleSqlMode(s, strict) {
    const read = async ()=>String((await s.query("SELECT @@SESSION.sql_mode", limitsOf(1, 16 * 1024)))[0]?.rows[0]?.[0] ?? "");
    try {
        const next = safeSqlMode(await read());
        if (next === undefined) return;
        try {
            await s.query(`SET SESSION sql_mode = ${quoteString(next)}`, limitsOf(1, 1000));
        } catch (e) {
            if (!(e instanceof MysqlError)) throw e;
        }
        const left = (await read()).split(",").filter((m)=>UNSAFE_MODES.includes(m.trim().toUpperCase()));
        if (left.length === 0) return;
        throw new InputError(`this server runs with sql_mode ${left.join(", ")}, which changes what quotes and backslashes mean, and the plugin could not switch it off for its own session. The read-only check cannot be trusted in that mode, so nothing was run.`);
    } catch (e) {
        if (strict || !(e instanceof MysqlError || e instanceof InputError)) throw e;
    }
}
async function readOnlySession(s, seconds, strictMode = false) {
    const notes = [];
    const maria = /mariadb/i.test(s.serverVersion);
    const set = maria ? `SET SESSION max_statement_time = ${seconds}` : `SET SESSION MAX_EXECUTION_TIME = ${seconds * 1000}`;
    try {
        await s.query(set, limitsOf(1, 1000));
    } catch (e) {
        if (!(e instanceof MysqlError)) throw e;
        notes.push(`(note: this server did not accept a per-statement time limit, so only the plugin's own ${seconds}s cut-off applies)`);
    }
    await settleSqlMode(s, strictMode);
    await s.query("START TRANSACTION READ ONLY", limitsOf(1, 1000));
    return notes;
}
function boundDb(c, asked) {
    const want = optStr(asked, 64, "database");
    if (c.database && want && want !== c.database) throw new InputError(`Connection "${c.name}" is bound to database "${c.database}"; other databases are not available here.`);
    return c.database ?? want;
}
export function dbTools(env) {
    const db = (o, name)=>pick(env, o, name, [
            "mysql"
        ]);
    const read = async (c, sqls, rows, maxBytes = OUT.default, strict = false)=>withMysql(env, c, "read", 30, async (s)=>{
            const notes = await readOnlySession(s, 30, strict);
            const sets = [];
            let skipped = 0;
            for (const [i, sql] of sqls.entries()){
                const got = await s.query(sql, limitsOf(rows, maxBytes));
                sets.push(...got);
                if (got.some((x)=>x.truncated)) {
                    skipped = sqls.length - i - 1;
                    break;
                }
            }
            if (skipped) notes.push(`(${skipped} more statement(s) were not run: the result above hit the row limit and the connection was dropped)`);
            return {
                sets,
                notes
            };
        });
    return [
        tool(env, {
            name: "db_tables",
            title: "表清单",
            description: "List tables of the database with engine, estimated rows, data and index size (MB) and comment. If the connection is not bound to a database and none is given, lists databases instead.",
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    database: {
                        type: "string",
                        description: "Only for connections not bound to a database"
                    },
                    like: {
                        type: "string",
                        description: "SQL LIKE pattern on the table name, e.g. order%"
                    }
                }
            }
        }, async (a, o)=>{
            const c = db(o, a.connection);
            const name = boundDb(c, a.database);
            if (!name) {
                const { sets } = await read(c, [
                    "SHOW DATABASES"
                ], 1000);
                return {
                    conn: c,
                    text: formatSets(sets),
                    summary: "databases"
                };
            }
            const like = optStr(a.like, 100, "like");
            const sql = `SELECT TABLE_NAME AS name, ENGINE AS engine, TABLE_ROWS AS rows_est, ROUND(DATA_LENGTH/1048576,1) AS data_mb, ROUND(INDEX_LENGTH/1048576,1) AS index_mb, TABLE_TYPE AS type, TABLE_COMMENT AS comment FROM information_schema.TABLES WHERE TABLE_SCHEMA = ${quoteString(name)}${like ? ` AND TABLE_NAME LIKE ${quoteString(like)}` : ""} ORDER BY TABLE_NAME`;
            const { sets } = await read(c, [
                sql
            ], 2000);
            const r = clip(formatSets(sets), OUT.default, "use like to narrow");
            return {
                conn: c,
                ...r,
                summary: like ? `${name} ${like}` : name
            };
        }),
        tool(env, {
            name: "db_schema",
            title: "表结构",
            description: "CREATE TABLE statements (columns, types, indexes, foreign keys) for up to 10 tables or views.",
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    tables: {
                        type: "array",
                        items: {
                            type: "string"
                        },
                        minItems: 1,
                        maxItems: 10
                    },
                    database: {
                        type: "string",
                        description: "Only for connections not bound to a database"
                    }
                },
                required: [
                    "tables"
                ]
            }
        }, async (a, o)=>{
            const c = db(o, a.connection);
            const name = boundDb(c, a.database);
            const tables = Array.isArray(a.tables) ? a.tables.filter((t)=>typeof t === "string" && !!t).slice(0, 10) : [];
            if (!tables.length) throw new InputError('"tables" is required');
            const text = await withMysql(env, c, "read", 30, async (s)=>{
                await readOnlySession(s, 30);
                const parts = [];
                for (const t of tables){
                    const ref = name ? `${quoteIdent(name)}.${quoteIdent(t)}` : quoteIdent(t);
                    try {
                        const [r] = await s.query(`SHOW CREATE TABLE ${ref}`, {
                            maxRows: 1,
                            maxCell: 60000,
                            maxBytes: OUT.max
                        });
                        parts.push(String(r?.rows[0]?.[1] ?? `(no definition for ${t})`) + ";");
                    } catch (e) {
                        parts.push(`-- ${t}: ${e.message}`);
                    }
                }
                return parts.join("\n\n");
            });
            return {
                conn: c,
                ...clip(text, OUT.max, "ask for fewer tables"),
                summary: tables.join(", ")
            };
        }),
        tool(env, {
            name: "db_query",
            title: "查询",
            description: "Run read-only SQL (SELECT, SHOW, DESC, EXPLAIN, TABLE, VALUES, HELP, WITH ... SELECT; up to 10 statements separated by ;) inside a READ ONLY transaction with a 30s server-side limit. Results are tab-separated; reading stops at the row limit (max_rows is per result) and long cells are cut at 2KB. Optimizer hint comments (/*+ ... */) are dropped, /*! ... */ comments and functions with side effects (SLEEP, GET_LOCK, LOAD_FILE ...) are refused. Prefer aggregates and LIMIT; EXPLAIN first on big tables.",
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    sql: {
                        type: "string"
                    },
                    max_rows: {
                        type: "integer",
                        minimum: 1,
                        maximum: 1000,
                        description: "Per result. Default 500"
                    }
                },
                required: [
                    "sql"
                ]
            }
        }, async (a, o)=>{
            const c = db(o, a.connection);
            const sql = reqStr(a.sql, "sql", 100000);
            const stmts = splitSql(sql);
            if (!stmts.length) throw new InputError("no SQL statement found");
            if (stmts.length > MAX_STATEMENTS) throw new InputError(`at most ${MAX_STATEMENTS} statements per call`);
            for (const st of stmts){
                const why = readOnlyProblem(st) ?? crossDatabaseProblem(st, c.database);
                if (why) throw new InputError(`${why}. To change data use db_execute on an operate-mode connection (the owner is asked every time).`);
            }
            const { sets, notes } = await read(c, stmts, int(a.max_rows, 500, 1, 1000), OUT.max, true);
            const r = clip([
                formatSets(sets),
                ...notes
            ].join("\n\n"), OUT.max, "select fewer columns or rows");
            return {
                conn: c,
                text: r.text,
                truncated: r.truncated || sets.some((x)=>x.truncated),
                summary: sql
            };
        }),
        tool(env, {
            name: "db_status",
            title: "数据库现场",
            description: "What the database is doing now: key status counters, running statements (processlist), open transactions and their age, lock waits, replication state. Without the PROCESS privilege only this account's own threads are visible.",
            effect: "read",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN
                }
            }
        }, async (a, o)=>{
            const c = db(o, a.connection);
            const sections = [
                [
                    "version and limits",
                    "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('version','max_connections','read_only','super_read_only','innodb_buffer_pool_size','long_query_time','slow_query_log','max_execution_time','wait_timeout')"
                ],
                [
                    "counters",
                    "SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime','Threads_connected','Threads_running','Max_used_connections','Questions','Slow_queries','Aborted_connects','Aborted_clients','Innodb_row_lock_waits','Innodb_row_lock_time_avg','Innodb_buffer_pool_wait_free','Created_tmp_disk_tables')"
                ],
                [
                    "running (not sleeping)",
                    "SELECT ID AS id, USER AS user, HOST AS host, DB AS db, COMMAND AS command, TIME AS secs, STATE AS state, LEFT(INFO, 300) AS info FROM information_schema.PROCESSLIST WHERE COMMAND <> 'Sleep' ORDER BY TIME DESC LIMIT 50"
                ],
                [
                    "open transactions",
                    "SELECT trx_mysql_thread_id AS thread, trx_state AS state, trx_started AS started, TIMESTAMPDIFF(SECOND, trx_started, NOW()) AS age_s, trx_rows_locked AS rows_locked, LEFT(trx_query, 300) AS query FROM information_schema.INNODB_TRX ORDER BY trx_started LIMIT 20"
                ],
                [
                    "lock waits",
                    "SELECT wait_age, locked_table, waiting_pid, LEFT(waiting_query,200) AS waiting_query, blocking_pid, LEFT(blocking_query,200) AS blocking_query FROM sys.innodb_lock_waits LIMIT 20"
                ]
            ];
            const text = await withMysql(env, c, "read", 30, async (s)=>{
                await readOnlySession(s, 20);
                const out = [];
                for (const [title, sql] of sections){
                    try {
                        out.push(`## ${title}\n${formatSets(await s.query(sql, limitsOf(100, 16 * 1024)))}`);
                    } catch (e) {
                        out.push(`## ${title}\n(unavailable: ${e.message})`);
                    }
                }
                let repl = "";
                for (const sql of [
                    "SHOW REPLICA STATUS",
                    "SHOW SLAVE STATUS"
                ]){
                    try {
                        const [r] = await s.query(sql, limitsOf(5, 16 * 1024));
                        if (!r?.rows.length) repl = "(not a replica)";
                        else {
                            const keep = /^(Source_Host|Master_Host|Replica_IO_Running|Slave_IO_Running|Replica_SQL_Running|Slave_SQL_Running|Seconds_Behind_Source|Seconds_Behind_Master|Last_IO_Error|Last_SQL_Error|Last_Error)$/;
                            repl = r.columns.map((col, i)=>[
                                    col.name,
                                    r.rows[0]?.[i]
                                ]).filter(([n])=>keep.test(n)).map(([n, v])=>`${n}: ${v ?? ""}`).join("\n");
                        }
                        break;
                    } catch (e) {
                        repl = `(unavailable: ${e.message})`;
                    }
                }
                out.push(`## replication\n${repl}`);
                return out.join("\n\n");
            });
            return {
                conn: c,
                ...clip(text, OUT.default),
                summary: "status"
            };
        }),
        tool(env, {
            name: "db_execute",
            title: "执行 SQL",
            description: "OPERATE: run any SQL on an operate-mode database with its operate account; statements separated by ; run one by one and stop at the first error. NOT one transaction: each statement commits on its own, so write START TRANSACTION / COMMIT yourself when a batch must be all-or-nothing. On a timeout the error lists what already ran (and took effect). The owner approves every call and sees the full SQL. What it may change is decided by that account's grants. Default timeout 30s, max 50s.",
            effect: "outward",
            inputSchema: {
                type: "object",
                properties: {
                    connection: CONN,
                    sql: {
                        type: "string"
                    },
                    timeout: {
                        type: "integer",
                        minimum: 1,
                        maximum: 50,
                        description: "Seconds, default 30"
                    }
                },
                required: [
                    "sql"
                ]
            }
        }, async (a, o)=>{
            const c = db(o, a.connection);
            needOperate(c);
            const sql = reqStr(a.sql, "sql", 200000);
            const stmts = splitSql(sql, true);
            if (!stmts.length) throw new InputError("no SQL statement found");
            if (stmts.length > 100) throw new InputError("at most 100 statements per call");
            const out = [];
            let running = 0;
            const before = ()=>[
                    ...out,
                    `(statement ${running + 1} of ${stmts.length} was running when the time ran out; ${stmts.length - running - 1} after it were not run. Everything reported above has already taken effect: do not re-run it blindly.)`
                ].join("\n\n");
            const text = await withMysql(env, c, "op", int(a.timeout, 30, 1, 50), async (s)=>{
                for(let i = 0; i < stmts.length; i++){
                    running = i;
                    const head = stmts.length > 1 ? `-- [${i + 1}/${stmts.length}] ${stmts[i].slice(0, 120).replace(/\s+/g, " ")}\n` : "";
                    try {
                        const sets = await s.query(stmts[i], limitsOf(200, 16 * 1024));
                        out.push(head + formatSets(sets));
                        if (sets.some((x)=>x.truncated) && i + 1 < stmts.length) {
                            out.push(`(result too big, connection dropped; ${stmts.length - i - 1} statement(s) not run)`);
                            break;
                        }
                    } catch (e) {
                        out.push(`${head}FAILED: ${e.message}`);
                        if (i + 1 < stmts.length) out.push(`(stopped; ${stmts.length - i - 1} statement(s) not run)`);
                        break;
                    }
                }
                return out.join("\n\n");
            }, before);
            return {
                conn: c,
                ...clip(text, OUT.max),
                summary: sql
            };
        })
    ];
}
