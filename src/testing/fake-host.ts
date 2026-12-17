/** 测试用的假宿主：每次调用一份新的 ctx（像宿主每次可能起新进程那样），存储、密钥、资源、推送都记下来 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { type CommandContext, commands } from "../main.ts";

export function fakeHost() {
  const data: Record<string, unknown> = {};
  const secrets = new Map<string, string>();
  const provided: { id: string; kind: string; name: string; note?: string }[][] = [];
  const emitted: string[] = [];
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "infra-main-"));
  /** 一次调用的 ctx：和宿主一样每次一份新的 */
  const ctx = (origin: unknown = null): CommandContext => ({
    dataDir,
    origin,
    data: {
      get: async () => structuredClone(data),
      write: async (k: string, v: unknown) => void (data[k] = structuredClone(v)),
    },
    secrets: {
      get: async (k: string) => secrets.get(k) ?? null,
      set: async (k: string, v: string | null) => void (v === null ? secrets.delete(k) : secrets.set(k, v)),
      keys: async () => [...secrets.keys()],
    },
    resources: { provide: async (items) => void provided.push(items) },
    emit: async (topic: string) => void emitted.push(topic),
  });
  const run = (name: string, params: unknown = {}, origin: unknown = null) => {
    const fn = commands[name];
    if (!fn) throw new Error(`no command ${name}`);
    return fn(params, ctx(origin)) as Promise<Record<string, unknown>>;
  };
  return { run, data, secrets, provided, emitted, dataDir };
}
