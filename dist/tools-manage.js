import { addressOf, NO_CONNECTIONS, table, tool, visible } from "./kit.js";
import { readConn } from "./store.js";
import { probe } from "./probe.js";
import { sshConfigHosts } from "./ssh.js";
import { InputError, KIND_LABEL } from "./types.js";
const FIELDS = {
    name: "name",
    note: "note",
    host: "host",
    port: "port",
    user: "user",
    identity_file: "identityFile",
    op_user: "opUser",
    op_identity_file: "opIdentityFile",
    database: "database",
    db: "db",
    tls: "tls"
};
const BY_KIND = {
    server: [
        "name",
        "note",
        "host",
        "port",
        "user",
        "identity_file",
        "op_user",
        "op_identity_file"
    ],
    mysql: [
        "name",
        "note",
        "host",
        "port",
        "user",
        "database",
        "op_user",
        "via",
        "tls",
        "password",
        "op_password"
    ],
    redis: [
        "name",
        "note",
        "host",
        "port",
        "db",
        "user",
        "op_user",
        "via",
        "tls",
        "password",
        "op_password"
    ]
};
const MODE_KEYS = [
    "mode",
    "operate",
    "operate_mode",
    "read_only",
    "readonly"
];
const MODE_REFUSED = "Agents cannot switch a connection to operate mode or change its mode: only the owner can, in the Servers & Data page. Connections added by agents are read-only.";
const NOT_REPORTED = "\n(Note: the change is saved, but reporting the updated list to Deskmate failed, so Project settings may still show the old list. It is reported again the next time the owner opens the Servers & Data page.)";
const CONN_NAME = {
    type: "string",
    description: "Name of an existing connection in this project (see infra_list)."
};
const PROPS = {
    name: {
        type: "string",
        description: "Short name agents use to pick the connection: lowercase letters, digits, - and _, starting with a letter or digit, max 40, unique."
    },
    note: {
        type: "string",
        description: "What it is for (shown to agents), e.g. 'prod API, app in /srv/app'. Max 500."
    },
    host: {
        type: "string",
        description: "server: hostname, IP, or a Host alias from the owner's ~/.ssh/config (then that entry's HostName, User, Port, IdentityFile and ProxyJump/jump hosts apply; an infra_add that fails for a server lists the aliases). mysql / redis: host as seen from this computer, or from the 'via' server when tunnelling (often 127.0.0.1)."
    },
    port: {
        type: "integer",
        minimum: 1,
        maximum: 65535,
        description: "Default: server 22 (or ~/.ssh/config), mysql 3306, redis 6379."
    },
    user: {
        type: "string",
        description: "server: SSH login (optional with a ~/.ssh/config alias). mysql: read account (required). redis: ACL user (optional; empty = default)."
    },
    identity_file: {
        type: "string",
        description: "server only: private key path, e.g. ~/.ssh/id_ed25519. Omit to use ssh-agent / ~/.ssh/config."
    },
    op_user: {
        type: "string",
        description: "Optional separate account for operate tools (server_exec / db_execute / redis_command). Setting it does NOT enable operate mode."
    },
    op_identity_file: {
        type: "string",
        description: "server only: private key for op_user."
    },
    database: {
        type: "string",
        description: "mysql only: bind the connection to this database (others become unavailable). Optional."
    },
    db: {
        type: "integer",
        minimum: 0,
        maximum: 255,
        description: "redis only: database number, default 0."
    },
    via: {
        type: "string",
        description: "mysql / redis only: name of a server connection in this project to tunnel through (ssh -W). Empty string removes the tunnel."
    },
    tls: {
        type: "string",
        enum: [
            "off",
            "prefer",
            "require",
            "verify"
        ],
        description: "mysql / redis only. off (default): no TLS. prefer: encrypt if the server offers it (mysql; Redis treats it as require). require: encrypt, certificate NOT verified (fine for self-signed). verify: encrypt and verify the certificate against this computer's trusted CAs and the host name; the connection fails if that does not hold."
    },
    password: {
        type: "string",
        description: "mysql / redis only: password of the read account. Stored in the owner's keychain, never shown back. On update, an empty string deletes the stored one; omit to keep it."
    },
    op_password: {
        type: "string",
        description: "mysql / redis only: password of op_user. Same storage rules as password."
    }
};
const rec = (v)=>typeof v === "object" && v !== null && !Array.isArray(v) ? v : {};
function readFields(a, kind, skip) {
    for (const k of Object.keys(a)){
        if (MODE_KEYS.includes(k)) throw new InputError(MODE_REFUSED);
        if (skip.includes(k)) continue;
        if (!BY_KIND[kind].includes(k)) throw new InputError(`"${k}" is not a field of a ${kind} connection. Fields: ${BY_KIND[kind].join(", ")}`);
    }
    const conn = {};
    for (const [k, field] of Object.entries(FIELDS))if (k in a) conn[field] = a[k];
    const passwords = {};
    for (const [k, role] of [
        [
            "password",
            "read"
        ],
        [
            "op_password",
            "op"
        ]
    ]){
        if (!(k in a)) continue;
        const v = a[k];
        if (typeof v !== "string") throw new InputError(`"${k}" must be a string`);
        passwords[role] = v === "" ? null : v;
    }
    return {
        conn,
        passwords
    };
}
function viaId(env, o, v) {
    if (v === undefined) return undefined;
    if (v === "" || v === null) return "";
    if (typeof v !== "string") throw new InputError('"via" must be a server connection name');
    const s = visible(env, o).find((c)=>c.kind === "server" && c.name === v);
    if (!s) {
        const names = visible(env, o).filter((c)=>c.kind === "server").map((c)=>c.name).join(", ");
        throw new InputError(`No server connection named "${v}" in this project. Servers here: ${names || "(none)"}`);
    }
    return s.id;
}
function mine(env, o, name) {
    const list = visible(env, o);
    if (!list.length) throw new InputError(NO_CONNECTIONS);
    if (typeof name !== "string" || !name) throw new InputError(`Say which connection ("connection"). Available: ${list.map((c)=>c.name).join(", ")}`);
    const c = list.find((x)=>x.name === name);
    if (!c) throw new InputError(`No connection named "${name}" here. Available: ${list.map((x)=>x.name).join(", ")}`);
    return c;
}
async function describe(env, o, c) {
    const stored = (await env.store.stored())[c.id] ?? [];
    const seen = [
        ...visible(env, o),
        c
    ];
    const pw = c.kind === "server" ? "n/a (ssh keys)" : stored.length ? stored.map((r)=>r === "read" ? "read" : "op").join(" + ") : "none";
    return table([
        "name",
        "kind",
        "mode",
        "address",
        "passwords stored",
        "note"
    ], [
        [
            c.name,
            c.kind,
            c.disabled ? "disabled" : c.mode === "operate" ? "operate" : "read-only",
            addressOf(c, seen),
            pw,
            c.note
        ]
    ]);
}
export function manageTools(env) {
    const changed = async ()=>await env.changed?.() !== false;
    const props = (keys)=>Object.fromEntries(keys.map((k)=>[
                k,
                PROPS[k]
            ]));
    const all = Object.keys(PROPS);
    const add = tool(env, {
        name: "infra_add",
        title: "添加连接",
        description: "Add a server (SSH), MySQL or Redis connection for the owner (the owner is asked, unless they chose to always allow this tool). Required: kind, name, host; mysql also needs user. Fields by kind — server: host, port, user, identity_file, op_user, op_identity_file; mysql: host, port, user, password, database, op_user, op_password, via, tls; redis: host, port, db, user, password, op_user, op_password, via, tls. New connections are always read-only; only the owner can enable operate mode. The new connection is not usable until the owner checks it for a project in Project settings → Resources. Passwords go to the keychain and are never shown back.",
        effect: "local",
        inputSchema: {
            type: "object",
            properties: {
                kind: {
                    type: "string",
                    enum: [
                        "server",
                        "mysql",
                        "redis"
                    ],
                    description: "What to add"
                },
                ...props(all)
            },
            required: [
                "kind",
                "name",
                "host"
            ],
            additionalProperties: false
        }
    }, async (a, o)=>{
        const kind = a.kind;
        if (kind !== "server" && kind !== "mysql" && kind !== "redis") throw new InputError('"kind" must be server, mysql or redis');
        let c;
        try {
            const { conn, passwords } = readFields(a, kind, [
                "kind"
            ]);
            const via = viaId(env, o, a.via);
            c = await env.store.save({
                ...conn,
                kind,
                mode: "read",
                disabled: false,
                ...via ? {
                    via
                } : {}
            }, passwords);
        } catch (e) {
            if (kind === "server" && e instanceof InputError) throw new InputError(e.message + sshAliasLine());
            throw e;
        }
        const reported = await changed();
        return {
            text: `Added ${KIND_LABEL[c.kind]} connection "${c.name}" (read-only).\n${await describe(env, o, c)}\nIt is not available to any project yet: ask the owner to check it for this project in Project settings → 资源 (Resources). Until then the infra tools here cannot see it. Operate mode can only be turned on by the owner in the Servers & Data page.${reported ? "" : NOT_REPORTED}`,
            summary: `add ${c.kind} ${c.name}`
        };
    });
    const update = tool(env, {
        name: "infra_update",
        title: "修改连接",
        description: "Change fields of a connection this project can use (the owner approves every call). Give the connection's current name in 'connection' and only the fields to change; a new 'name' renames it. Kind cannot change, and mode (read-only / operate) cannot be changed by agents. An empty string clears an optional field (for password / op_password: deletes the stored password). 'disabled' turns the connection off or back on.",
        effect: "local",
        inputSchema: {
            type: "object",
            properties: {
                connection: CONN_NAME,
                ...props(all),
                disabled: {
                    type: "boolean",
                    description: "true turns the connection off for all agents; false turns it back on."
                }
            },
            required: [
                "connection"
            ],
            additionalProperties: false
        }
    }, async (a, o)=>{
        const target = mine(env, o, a.connection);
        const { conn, passwords } = readFields(a, target.kind, [
            "connection",
            "disabled"
        ]);
        if ("disabled" in a && typeof a.disabled !== "boolean") throw new InputError('"disabled" must be true or false');
        const via = viaId(env, o, a.via);
        let moved = [];
        const cleared = [];
        const c = await env.store.edit(target.id, (before)=>{
            const next = {
                ...before,
                ...conn
            };
            next.mode = before.mode;
            if (typeof a.disabled === "boolean") next.disabled = a.disabled;
            if (via !== undefined) {
                if (via) next.via = via;
                else delete next.via;
            }
            const after = readConn(next, {
                id: before.id,
                createdAt: before.createdAt,
                now: before.updatedAt
            });
            const was = before;
            moved = [
                "host",
                "port",
                "via",
                "tls",
                "user",
                "opUser"
            ].filter((k)=>after[k] !== was[k]);
            if (before.kind !== "server" && moved.length > 0) {
                const opOnly = moved.every((k)=>k === "opUser");
                for (const role of [
                    "read",
                    "op"
                ]){
                    if (passwords[role] !== undefined) continue;
                    if (role === "read" && opOnly) continue;
                    passwords[role] = null;
                    cleared.push(role === "read" ? "password" : "op_password");
                }
            }
            return {
                raw: next,
                passwords
            };
        });
        const reported = await changed();
        const note = cleared.length ? `\nBecause ${moved.join(", ")} changed, the stored ${cleared.join(" and ")} was removed; the owner (or you, with their say) must give it again.` : "";
        return {
            conn: c,
            text: `Updated "${c.name}".${note}\n${await describe(env, o, c)}${reported ? "" : NOT_REPORTED}`,
            summary: `update ${c.name}`
        };
    });
    const remove = tool(env, {
        name: "infra_remove",
        title: "删除连接",
        description: "Delete a connection this project can use, together with its stored passwords, for every project. The owner approves every single call. Refused while a database or Redis connection still tunnels through this server.",
        effect: "local",
        inputSchema: {
            type: "object",
            properties: {
                connection: CONN_NAME
            },
            required: [
                "connection"
            ],
            additionalProperties: false
        }
    }, async (a, o)=>{
        const c = mine(env, o, a.connection);
        const users = env.store.list().filter((x)=>x.kind !== "server" && x.via === c.id);
        if (users.length) {
            const ids = new Set(o.resources);
            const named = users.filter((u)=>ids.has(u.id)).map((u)=>u.name);
            const hidden = users.length - named.length;
            throw new InputError(`"${c.name}" is still used as the tunnel ('via') of ${[
                ...named,
                ...hidden ? [
                    `${hidden} connection(s) outside this project`
                ] : []
            ].join(", ")}. Change those first.`);
        }
        await env.store.remove(c.id);
        const reported = await changed();
        return {
            text: `Deleted ${KIND_LABEL[c.kind]} connection "${c.name}" and its stored passwords.${reported ? "" : NOT_REPORTED}`,
            summary: `remove ${c.kind} ${c.name}`
        };
    });
    const test = tool(env, {
        name: "infra_test",
        title: "测试连接",
        description: "Connect once to a connection this project can use and report what the account can do (same check as the owner's Test button): reachability, server version, the account's grants / ACL / docker and sudo access, and warnings such as a read account that can write. It changes no data; on a server it tries sudo -n once (that may show in the auth log), on Redis it sends a few write commands that do nothing on a key that does not exist.",
        effect: "read",
        inputSchema: {
            type: "object",
            properties: {
                connection: CONN_NAME
            },
            required: [
                "connection"
            ],
            additionalProperties: false
        }
    }, async (a, o)=>{
        const c = mine(env, o, a.connection);
        const r = await probe(env, c);
        const lines = [
            r.ok ? `OK in ${r.ms}ms` : `FAILED after ${r.ms}ms: ${r.error ?? "unknown error"}`,
            ...r.facts.map((f)=>`- ${f}`),
            ...r.warnings.map((w)=>`! ${w}`)
        ];
        if (!r.ok) throw new InputError(lines.join("\n"));
        return {
            conn: c,
            text: lines.join("\n"),
            summary: `test ${c.name}`
        };
    });
    return [
        add,
        update,
        remove,
        test
    ];
}
export function sshAliasLine() {
    const hosts = sshConfigHosts();
    return hosts.length ? `\n\n~/.ssh/config hosts usable as "host" for infra_add: ${hosts.slice(0, 50).join(", ")}` : "";
}
