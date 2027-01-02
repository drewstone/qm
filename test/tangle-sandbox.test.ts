import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildSandboxProviders, loadSandboxProviders } from "../src/sandbox/sandbox-providers.ts";
import { sandboxScopeName } from "../src/sandbox/exec-sandbox-base.ts";

const TOKEN = "sk-tan-test";
const scope = "sandbox-tangle-1";

interface FakeBox {
  id: string;
  name: string;
  status: "running" | "stopped" | "deleted";
  home: string;
  ephemeral: boolean;
  memoryMB?: number;
  egressPolicy?: { mode: string; allowDomains?: string[] };
  creates: unknown[];
}

const boxes = new Map<string, FakeBox>();
let nextId = 1;
let lastCreate: Record<string, unknown> | undefined;
let lastSpawn: Record<string, unknown> | undefined;
let serverUrl = "";
let closeServer: () => Promise<void>;

const ctx = {
  env: {} as NodeJS.ProcessEnv,
  defaultTimeoutSec: 30,
  credentialPaths: [],
  advertisedTools: [],
  installFiles: () => [],
  blobStaging: {},
  creatorOf: () => Promise.resolve(undefined),
  createdBy: () => Promise.resolve(undefined),
  onError: () => undefined,
};

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  if (!chunks.length) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
}

function runGuest(
  home: string,
  script: string,
  timeoutMs: number,
): Promise<{ code: number; stdout: string; stderr: string; timedOut: boolean }> {
  mkdirSync(join(home, "workspace"), { recursive: true });
  const rewritten = script.replaceAll("/home/agent", home);
  return new Promise((resolve) => {
    const child = spawn("bash", ["-c", rewritten], {
      cwd: home,
      env: { PATH: process.env.PATH, HOME: home },
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
    }, timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({
        code: code ?? 124,
        stdout: stdout.replaceAll(home, "/home/agent"),
        stderr: stderr.replaceAll(home, "/home/agent"),
        timedOut: signal === "SIGKILL",
      });
    });
  });
}

function startFake(): Promise<void> {
  const server = createServer((req, res) => {
    void (async () => {
      if (req.headers.authorization !== `Bearer ${TOKEN}`) {
        json(res, 401, { error: { code: "UNAUTHORIZED", message: "missing key" } });
        return;
      }
      const url = new URL(req.url ?? "/", "http://tangle.test");
      const parts = url.pathname.split("/").filter(Boolean);
      if (req.method === "GET" && url.pathname === "/v1/sandboxes") {
        const live = [...boxes.values()].filter((box) => box.status !== "deleted");
        json(res, 200, {
          sandboxes: live.map(publicBox),
          listingComplete: true,
        });
        return;
      }
      if (req.method === "POST" && url.pathname === "/v1/sandboxes") {
        const body = await readBody(req);
        lastCreate = body;
        const id = `sbx_${nextId++}`;
        const home = mkdtempSync(join(tmpdir(), "qm-tangle-guest-"));
        const box: FakeBox = {
          id,
          name: String(body.name ?? id),
          status: "running",
          home,
          ephemeral: body.ephemeral === true,
          ...(typeof (body.resources as { memoryMB?: number } | undefined)?.memoryMB === "number"
            ? { memoryMB: (body.resources as { memoryMB: number }).memoryMB }
            : {}),
          ...(body.egressPolicy ? { egressPolicy: body.egressPolicy as FakeBox["egressPolicy"] } : {}),
          creates: [body],
        };
        boxes.set(id, box);
        json(res, 201, publicBox(box));
        return;
      }
      const id = parts[2];
      const box = id ? boxes.get(id) : undefined;
      if (parts[0] === "v1" && parts[1] === "sandboxes" && id && parts.length === 3 && req.method === "GET") {
        if (!box || box.status === "deleted") {
          json(res, 404, { error: { code: "NOT_FOUND", message: "Sandbox not found" } });
          return;
        }
        json(res, 200, publicBox(box));
        return;
      }
      if (!box || box.status === "deleted") {
        json(res, 404, { error: { code: "NOT_FOUND", message: "Sandbox not found" } });
        return;
      }
      if (req.method === "POST" && parts[3] === "stop") {
        box.status = "stopped";
        json(res, 200, publicBox(box));
        return;
      }
      if (req.method === "POST" && parts[3] === "resume") {
        box.status = "running";
        json(res, 200, publicBox(box));
        return;
      }
      if (req.method === "DELETE" && parts.length === 3) {
        box.status = "deleted";
        rmSync(box.home, { recursive: true, force: true });
        json(res, 200, { success: true, outcome: "destroyed" });
        return;
      }
      if (req.method === "PATCH" && parts[3] === "egress") {
        const body = await readBody(req);
        box.egressPolicy = {
          mode: String(body.mode ?? box.egressPolicy?.mode ?? "open"),
          ...(Array.isArray(body.allowDomains) ? { allowDomains: body.allowDomains as string[] } : {}),
        };
        json(res, 200, { egressPolicy: box.egressPolicy, source: "sandbox" });
        return;
      }
      if (req.method === "POST" && parts[3] === "runtime" && parts[4] === "process" && parts[5] === "spawn") {
        if (box.status !== "running") {
          json(res, 409, { error: { code: "INVALID_STATE", message: "sandbox is stopped" } });
          return;
        }
        const body = await readBody(req);
        lastSpawn = body;
        const args = Array.isArray(body.args) ? body.args.map(String) : [];
        const script = body.executable === "bash" && args[0] === "-c" ? (args[1] ?? "") : "";
        const timeoutMs = typeof body.timeoutMs === "number" ? body.timeoutMs : 30_000;
        const result = await runGuest(box.home, script, timeoutMs);
        if (result.timedOut) {
          json(res, 408, { success: false, data: { exitCode: 124, stdout: result.stdout, stderr: result.stderr } });
          return;
        }
        json(res, 201, {
          success: true,
          data: {
            pid: 1,
            command: "bash",
            exitCode: result.code,
            stdout: result.stdout,
            stderr: result.stderr,
            durationMs: 1,
          },
        });
        return;
      }
      json(res, 404, { error: { code: "NOT_FOUND", message: url.pathname } });
    })().catch((error: unknown) => {
      json(res, 500, { error: { code: "INTERNAL", message: error instanceof Error ? error.message : "error" } });
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("fake tangle did not bind");
      serverUrl = `http://127.0.0.1:${address.port}`;
      closeServer = () =>
        new Promise((done, fail) => {
          server.close((error) => (error ? fail(error) : done()));
        });
      resolve();
    });
  });
}

function publicBox(box: FakeBox): Record<string, unknown> {
  return {
    id: box.id,
    name: box.name,
    status: box.status,
    createdAt: "2027-01-01T00:00:00Z",
    capabilities: [],
    ...(box.memoryMB ? { resources: { memoryMB: box.memoryMB } } : { resources: { memoryMB: 2048 } }),
    ...(box.egressPolicy ? { egressPolicy: box.egressPolicy } : {}),
  };
}

function loadTangle(env: NodeJS.ProcessEnv) {
  const providers = loadSandboxProviders(join(import.meta.dirname, "..", "sandbox-providers"));
  return buildSandboxProviders({ ...ctx, env }, providers).tangle;
}

before(async () => {
  await startFake();
});

after(async () => {
  await closeServer();
  for (const box of boxes.values()) rmSync(box.home, { recursive: true, force: true });
});

test("tangle stays unloaded until TANGLE_API_KEY is set", () => {
  const providers = loadSandboxProviders(join(import.meta.dirname, "..", "sandbox-providers"));
  assert.deepEqual(
    providers.map((provider) => provider.id),
    ["tangle"],
  );
  assert.equal(loadTangle({}), undefined);
});

test("tangle provisions, runs commands, and keeps files across a stop", async () => {
  const sandbox = loadTangle({ TANGLE_API_KEY: TOKEN, TANGLE_BASE_URL: serverUrl, PATH: process.env.PATH });
  assert.ok(sandbox);
  assert.equal(sandbox.profile.backend, "tangle");
  const handle = await sandbox.provision(scope, { env: { MY_VAR: "v1" } });
  assert.equal(handle.rootDir, "/home/agent/workspace");
  assert.equal(lastCreate?.agent, false);
  assert.equal(lastCreate?.name, sandboxScopeName("qm", scope));
  const ran = await sandbox.run(handle, "pwd; echo VAR=$MY_VAR; echo out; echo err >&2");
  assert.equal(ran.code, 0);
  assert.match(ran.stdout, /\/home\/agent\/workspace/);
  assert.match(ran.stdout, /VAR=v1/);
  assert.match(ran.stdout, /out/);
  assert.match(ran.stderr, /err/);
  assert.equal(lastSpawn?.executable, "bash");
  assert.equal(lastSpawn?.blocking, true);
  await sandbox.writeFile(handle, "note.txt", "kept");
  await sandbox.teardown(handle);
  const stopped = [...boxes.values()].find((box) => box.name === handle.id);
  assert.equal(stopped?.status, "stopped");
  const again = await sandbox.provision(scope);
  assert.equal(await sandbox.readFile(again, "note.txt"), "kept");
  assert.equal(await sandbox.readFile(again, "missing.txt"), null);
  const status = await sandbox.computerStatus?.(scope);
  assert.equal(status?.guestResponsive, true);
  await sandbox.destroyScope?.(scope);
  assert.equal(
    [...boxes.values()].some((box) => box.name === handle.id && box.status !== "deleted"),
    false,
  );
});

test("tangle scratch computers are deleted on teardown", async () => {
  const sandbox = loadTangle({ TANGLE_API_KEY: TOKEN, TANGLE_BASE_URL: serverUrl });
  assert.ok(sandbox);
  const handle = await sandbox.provision(scope, { scratch: { key: "turn-1" } });
  assert.equal(handle.scratch, true);
  assert.equal((await sandbox.run(handle, "echo scratch")).stdout, "scratch\n");
  assert.equal(lastCreate?.ephemeral, true);
  await sandbox.teardown(handle);
  assert.equal(
    [...boxes.values()].some((box) => box.name === handle.id && box.status !== "deleted"),
    false,
  );
});

test("tangle maps a deny-all turn policy and a memory size onto create", async () => {
  const sandbox = loadTangle({ TANGLE_API_KEY: TOKEN, TANGLE_BASE_URL: serverUrl });
  assert.ok(sandbox);
  const sized = "sandbox-tangle-size";
  const handle = await sandbox.provision(sized, { memoryGb: 4, egress: { allowedHosts: [], denyAll: true } });
  assert.equal(lastCreate?.resources && (lastCreate.resources as { memoryMB: number }).memoryMB, 4096);
  assert.deepEqual(lastCreate?.egressPolicy, { mode: "blocked" });
  await sandbox.destroyScope?.(sized);
  await sandbox.teardown(handle, { destroy: true });
});

test("tangle parks with stop, resumes on the next open, and deletes on destroy", async () => {
  const sandbox = loadTangle({ TANGLE_API_KEY: TOKEN, TANGLE_BASE_URL: serverUrl });
  assert.ok(sandbox);
  const parked = "sandbox-tangle-park";
  const handle = await sandbox.provision(parked);
  await sandbox.writeFile(handle, "parked.txt", "still here");
  await sandbox.teardown(handle);
  const stopped = [...boxes.values()].find((box) => box.name === handle.id);
  assert.equal(stopped?.status, "stopped");
  const status = await sandbox.computerStatus?.(parked);
  assert.equal(status?.lifecycleState, "paused");
  assert.equal(status?.guestResponsive, false);
  const again = await sandbox.provision(parked);
  assert.equal([...boxes.values()].find((box) => box.name === handle.id)?.status, "running");
  assert.equal(await sandbox.readFile(again, "parked.txt"), "still here");
  await sandbox.teardown(again, { keepWarm: true });
  assert.equal([...boxes.values()].find((box) => box.name === handle.id)?.status, "running");
  await sandbox.teardown(again, { destroy: true });
  assert.equal(
    [...boxes.values()].some((box) => box.name === handle.id && box.status !== "deleted"),
    false,
  );
});

test("tangle refuses a memory change after create", async () => {
  const sandbox = loadTangle({ TANGLE_API_KEY: TOKEN, TANGLE_BASE_URL: serverUrl });
  assert.ok(sandbox);
  const sized = "sandbox-tangle-resize";
  const handle = await sandbox.provision(sized, { memoryGb: 4 });
  assert.equal((lastCreate?.resources as { memoryMB?: number } | undefined)?.memoryMB, 4096);
  await assert.rejects(sandbox.provision(sized, { memoryGb: 8 }), /memory is fixed at create \(4096 MB\)/);
  await assert.rejects(
    sandbox.restartComputer?.(sized, 8) ?? Promise.resolve(),
    /memory is fixed at create \(4096 MB\)/,
  );
  assert.equal([...boxes.values()].find((box) => box.name === handle.id)?.status, "running");
  await sandbox.restartComputer?.(sized, 4);
  assert.equal([...boxes.values()].find((box) => box.name === handle.id)?.status, "running");
  await sandbox.destroyScope?.(sized);
});
