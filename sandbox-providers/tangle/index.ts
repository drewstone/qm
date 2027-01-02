import {
  createBackendBlobStaging,
  createExecByteFiles,
  createExecExport,
  createExecFileOps,
  createExecProcessSessions,
  createExecSandboxBase,
  createLayerToolInstaller,
  ephemeralCredLinkPaths,
  errMessage,
  execDetached,
  fetchWithRetry,
  sandboxScopeName,
  sleep,
  type ExecResult,
  type Sandbox,
  type SandboxHandle,
  type SandboxProvider,
  type TeardownOptions,
} from "qm/sandbox-provider";

const HOME_DIR = "/home/agent";
const DEFAULT_BASE_URL = "https://sandbox.tangle.tools";
const READY_TIMEOUT_MS = 120_000;
const READY_POLL_MS = 1_000;
const LIST_PAGE = 1_000;
const EXEC_SYNC_MAX_SEC = 600;
const EXEC_TIMEOUT_MIN_MS = 100;
const EXEC_TIMEOUT_MAX_MS = 600_000;
const ALLOW_DOMAINS_MAX = 100;
const GONE = new Set(["failed", "expired", "deleted"]);

interface TangleSandbox {
  id: string;
  name?: string;
  status: string;
  error?: string;
  egressPolicy?: { mode?: string; allowDomains?: unknown };
}

interface TangleEgressPolicy {
  mode: "open" | "strict" | "blocked";
  allowDomains?: string[];
}

const provider: SandboxProvider = {
  id: "tangle",
  build(ctx): Sandbox | undefined {
    const apiKey = ctx.env.TANGLE_API_KEY?.trim();
    if (!apiKey) return undefined;
    const baseUrl = (ctx.env.TANGLE_BASE_URL ?? ctx.env.SANDBOX_BASE_URL ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    const egressProxyUrl = ctx.env.EGRESS_PROXY_URL?.trim() || undefined;
    const egressProxyHost = egressProxyUrl ? new URL(egressProxyUrl).hostname : undefined;
    const idByName = new Map<string, string>();
    const egressByScope = new Map<string, TangleEgressPolicy | undefined>();

    const fail = async (action: string, res: Response): Promise<never> => {
      const body = await res.text().catch(() => "");
      let detail = body.trim();
      try {
        const parsed = JSON.parse(body) as {
          code?: string;
          error?: string | { code?: string; message?: string };
          message?: string;
        };
        const nested = typeof parsed.error === "object" ? parsed.error : undefined;
        const code = parsed.code ?? nested?.code;
        const message =
          nested?.message ?? (typeof parsed.error === "string" ? parsed.error : undefined) ?? parsed.message;
        detail = [code, message].filter(Boolean).join(": ") || detail;
      } catch {
        detail = detail || res.statusText;
      }
      throw new Error(`tangle ${action}: HTTP ${res.status}${detail ? ` ${detail}` : ""}`);
    };

    const send = (
      method: string,
      path: string,
      body?: unknown,
      timeoutMs = 60_000,
      headers?: Record<string, string>,
    ): Promise<Response> =>
      fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${apiKey}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: AbortSignal.timeout(timeoutMs),
      });

    const api = (
      method: string,
      path: string,
      body?: unknown,
      timeoutMs?: number,
      headers?: Record<string, string>,
    ) => {
      const operation = () => send(method, path, body, timeoutMs, headers);
      return method === "GET" || method === "DELETE"
        ? fetchWithRetry(operation, "idempotent", timeoutMs ? { timeoutMs } : {})
        : operation();
    };

    const apiJson = async <T>(
      method: string,
      path: string,
      body?: unknown,
      timeoutMs?: number,
      headers?: Record<string, string>,
    ): Promise<T> => {
      const res = await api(method, path, body, timeoutMs, headers);
      if (!res.ok) await fail(`${method} ${path}`, res);
      if (res.status === 204) return undefined as T;
      return (await res.json()) as T;
    };

    const waitOperation = async (sandboxId: string, operationId: string): Promise<void> => {
      const deadline = Date.now() + READY_TIMEOUT_MS;
      for (;;) {
        const op = await apiJson<{ state: string; error?: { message?: string; code?: string } }>(
          "GET",
          `/v1/sandboxes/${encodeURIComponent(sandboxId)}/operations/${encodeURIComponent(operationId)}`,
        );
        if (op.state === "succeeded") return;
        if (op.state === "failed")
          throw new Error(
            `tangle operation ${operationId}: ${op.error?.code ?? "failed"}${op.error?.message ? ` ${op.error.message}` : ""}`,
          );
        if (Date.now() > deadline)
          throw new Error(`tangle operation ${operationId}: not finished after ${READY_TIMEOUT_MS}ms`);
        await sleep(READY_POLL_MS);
      }
    };

    const readSandbox = async (id: string): Promise<TangleSandbox | null> => {
      const res = await api("GET", `/v1/sandboxes/${encodeURIComponent(id)}`);
      if (res.status === 404) return null;
      if (!res.ok) await fail(`GET /v1/sandboxes/${id}`, res);
      return (await res.json()) as TangleSandbox;
    };

    const listSandboxes = async (): Promise<TangleSandbox[]> => {
      const found: TangleSandbox[] = [];
      let offset = 0;
      for (;;) {
        const page = await apiJson<{ sandboxes: TangleSandbox[]; listingComplete: boolean }>(
          "GET",
          `/v1/sandboxes?scope=all&limit=${LIST_PAGE}&offset=${offset}`,
        );
        found.push(...page.sandboxes);
        if (page.listingComplete || page.sandboxes.length === 0) return found;
        offset += page.sandboxes.length;
      }
    };

    const findByName = async (name: string): Promise<TangleSandbox | null> => {
      const cached = idByName.get(name);
      if (cached) {
        const current = await readSandbox(cached);
        if (current && !GONE.has(current.status)) return current;
        idByName.delete(name);
      }
      const match = (await listSandboxes()).find((sandbox) => sandbox.name === name && !GONE.has(sandbox.status));
      if (match) idByName.set(name, match.id);
      return match ?? null;
    };

    const waitRunning = async (id: string): Promise<TangleSandbox> => {
      const deadline = Date.now() + READY_TIMEOUT_MS;
      for (;;) {
        const info = await readSandbox(id);
        if (!info) throw new Error(`tangle sandbox ${id}: not found`);
        if (info.status === "running") return info;
        if (GONE.has(info.status))
          throw new Error(`tangle sandbox ${id}: ${info.status}${info.error ? ` ${info.error}` : ""}`);
        if (Date.now() > deadline)
          throw new Error(`tangle sandbox ${id}: not running after ${READY_TIMEOUT_MS}ms (status=${info.status})`);
        await sleep(READY_POLL_MS);
      }
    };

    const policyFor = (scope: string | undefined): TangleEgressPolicy | undefined => {
      if (egressProxyHost) return { mode: "strict", allowDomains: [egressProxyHost] };
      return scope ? egressByScope.get(scope) : undefined;
    };

    const applyEgress = async (info: TangleSandbox, policy: TangleEgressPolicy | undefined): Promise<void> => {
      if (!policy || info.status !== "running") return;
      const current = info.egressPolicy;
      const currentDomains = Array.isArray(current?.allowDomains)
        ? current.allowDomains.filter((entry): entry is string => typeof entry === "string")
        : [];
      const nextDomains = policy.allowDomains ?? [];
      if (current?.mode === policy.mode && currentDomains.join("\0") === nextDomains.join("\0")) return;
      const res = await api("PATCH", `/v1/sandboxes/${encodeURIComponent(info.id)}/egress`, policy);
      if (!res.ok) await fail(`PATCH /v1/sandboxes/${info.id}/egress`, res);
    };

    const createSandbox = async (
      name: string,
      opts: { ephemeral?: boolean; memoryGb?: number; policy?: TangleEgressPolicy },
    ): Promise<TangleSandbox> => {
      const body = {
        name,
        agent: false,
        metadata: { qm: name },
        idempotencyKey: name,
        ...(opts.ephemeral ? { ephemeral: true } : {}),
        ...(opts.memoryGb ? { resources: { memoryMB: Math.round(opts.memoryGb * 1024) } } : {}),
        ...(opts.policy ? { egressPolicy: opts.policy } : {}),
      };
      const res = await api("POST", "/v1/sandboxes", body, READY_TIMEOUT_MS, { "Idempotency-Key": name });
      if (!res.ok) await fail(`POST /v1/sandboxes ${name}`, res);
      const created = (await res.json()) as TangleSandbox;
      if (GONE.has(created.status)) {
        await deleteById(created.id);
        const retry = await api(
          "POST",
          "/v1/sandboxes",
          { ...body, idempotencyKey: `${name}-${created.id}` },
          READY_TIMEOUT_MS,
          { "Idempotency-Key": `${name}-${created.id}` },
        );
        if (!retry.ok) await fail(`POST /v1/sandboxes ${name}`, retry);
        const again = (await retry.json()) as TangleSandbox;
        idByName.set(name, again.id);
        return waitRunning(again.id);
      }
      idByName.set(name, created.id);
      return created.status === "running" ? created : waitRunning(created.id);
    };

    const resumeSandbox = async (info: TangleSandbox): Promise<TangleSandbox> => {
      const res = await api("POST", `/v1/sandboxes/${encodeURIComponent(info.id)}/resume`, {}, READY_TIMEOUT_MS);
      if (!res.ok) await fail(`POST /v1/sandboxes/${info.id}/resume`, res);
      const resumed = (await res.json()) as TangleSandbox;
      return resumed.status === "running" ? resumed : waitRunning(info.id);
    };

    const stopById = async (id: string): Promise<void> => {
      const res = await api("POST", `/v1/sandboxes/${encodeURIComponent(id)}/stop`, {}, READY_TIMEOUT_MS);
      if (res.status === 404) return;
      if (res.status === 202) {
        const accepted = (await res.json()) as { operation?: { id?: string } };
        if (!accepted.operation?.id) throw new Error(`tangle stop ${id}: accepted without an operation id`);
        await waitOperation(id, accepted.operation.id);
        return;
      }
      if (!res.ok) await fail(`POST /v1/sandboxes/${id}/stop`, res);
    };

    const deleteById = async (id: string): Promise<void> => {
      const res = await api("DELETE", `/v1/sandboxes/${encodeURIComponent(id)}`);
      if (res.status === 404) return;
      if (res.status === 202) {
        const accepted = (await res.json()) as { operation?: { id?: string } };
        if (!accepted.operation?.id) throw new Error(`tangle delete ${id}: accepted without an operation id`);
        await waitOperation(id, accepted.operation.id);
        return;
      }
      if (!res.ok) await fail(`DELETE /v1/sandboxes/${id}`, res);
    };

    const deleteByName = async (name: string): Promise<void> => {
      const found = await findByName(name);
      idByName.delete(name);
      if (found) await deleteById(found.id);
    };

    const ensureNamed = async (
      name: string,
      opts: { ephemeral?: boolean; memoryGb?: number; policy?: TangleEgressPolicy; onStatus?: (text: string) => void },
    ): Promise<{ info: TangleSandbox; coldStart: boolean }> => {
      const existing = await findByName(name);
      if (existing?.status === "running") {
        await applyEgress(existing, opts.policy);
        return { info: existing, coldStart: false };
      }
      if (existing?.status === "stopped") {
        opts.onStatus?.("resuming Tangle sandbox");
        const resumed = await resumeSandbox(existing);
        await applyEgress(resumed, opts.policy);
        return { info: resumed, coldStart: true };
      }
      if (existing && (existing.status === "pending" || existing.status === "provisioning")) {
        opts.onStatus?.("waiting for Tangle sandbox");
        const ready = await waitRunning(existing.id);
        await applyEgress(ready, opts.policy);
        return { info: ready, coldStart: true };
      }
      if (existing) await deleteById(existing.id);
      opts.onStatus?.("creating Tangle sandbox");
      const created = await createSandbox(name, opts);
      await applyEgress(created, opts.policy);
      return { info: created, coldStart: true };
    };

    const spawn = async (id: string, script: string, timeoutSec: number): Promise<ExecResult> => {
      const timeoutMs = Math.min(EXEC_TIMEOUT_MAX_MS, Math.max(EXEC_TIMEOUT_MIN_MS, timeoutSec * 1000));
      const res = await send(
        "POST",
        `/v1/sandboxes/${encodeURIComponent(id)}/runtime/process/spawn`,
        { executable: "bash", args: ["-c", script], blocking: true, timeoutMs },
        timeoutMs + 15_000,
      );
      const text = await res.text();
      let parsed: {
        success?: boolean;
        data?: { exitCode?: number; stdout?: string; stderr?: string };
        error?: string | { message?: string };
      } = {};
      try {
        parsed = JSON.parse(text) as typeof parsed;
      } catch {
        parsed = {};
      }
      if (res.status === 408) {
        return {
          stdout: parsed.data?.stdout ?? "",
          stderr: parsed.data?.stderr ?? text,
          code: 124,
          timedOut: true,
        };
      }
      if (!res.ok) {
        throw new Error(`tangle exec ${id}: HTTP ${res.status} ${text.trim() || res.statusText}`);
      }
      return {
        stdout: parsed.data?.stdout ?? "",
        stderr: parsed.data?.stderr ?? "",
        code: parsed.data?.exitCode ?? (parsed.success === false ? 1 : 0),
        timedOut: false,
      };
    };

    const readySandbox = async (found: TangleSandbox): Promise<TangleSandbox> => {
      if (found.status === "running") return found;
      if (found.status === "stopped") return resumeSandbox(found);
      if (found.status === "pending" || found.status === "provisioning") return waitRunning(found.id);
      throw new Error(`tangle sandbox ${found.id}: ${found.status}${found.error ? ` ${found.error}` : ""}`);
    };

    const refuseMemoryChange = (info: TangleSandbox, memoryGb: number | undefined): void => {
      if (memoryGb === undefined) return;
      const granted = existingMemoryMb(info);
      if (granted === undefined || granted === Math.round(memoryGb * 1024)) return;
      throw new Error(
        `tangle sandbox ${info.name ?? info.id}: memory is fixed at create (${granted} MB); Tangle has no resize route`,
      );
    };

    const exec = async (name: string, script: string, timeoutSec: number): Promise<ExecResult> => {
      const found = await findByName(name);
      if (!found) throw new Error(`tangle sandbox ${name}: not found`);
      const info = await readySandbox(found);
      if (timeoutSec > EXEC_SYNC_MAX_SEC)
        return execDetached(
          "tangle",
          (_machine, detachedScript, detachedTimeout) => spawn(info.id, detachedScript, detachedTimeout),
          HOME_DIR,
          name,
          script,
          timeoutSec,
        );
      return spawn(info.id, script, timeoutSec);
    };

    const { writeAbsBytes, readAbsBytes } = createExecByteFiles("tangle", exec);
    const base = createExecSandboxBase({
      label: "tangle",
      prefix: "qm",
      homeDir: HOME_DIR,
      defaultTimeoutSec: ctx.defaultTimeoutSec,
      credentialPaths: ctx.credentialPaths,
      ...(egressProxyUrl ? { egressProxyUrl } : {}),
      deleteFailureCode: "tangle_delete_failed",
      onError: ctx.onError,
      exec,
      writeAbsBytes,
      readAbsBytes,
      ensureResident: async (name, onStatus, memoryGb) => {
        const scope = base.scopeFor(name);
        const { coldStart } = await ensureNamed(name, {
          ...(memoryGb ? { memoryGb } : {}),
          policy: policyFor(scope),
          ...(onStatus ? { onStatus } : {}),
        });
        return { coldStart };
      },
      isProvisioned: (name) => idByName.has(name),
      recreateScratch: async (name) => {
        await deleteByName(name);
        await ensureNamed(name, { ephemeral: true, policy: policyFor(undefined) });
      },
      deleteInstance: (name) => deleteByName(name),
      forgetInstance: (name) => {
        idByName.delete(name);
      },
      ...(egressProxyHost
        ? {
            ensureEgress: async (name: string) => {
              const found = await findByName(name);
              if (found) await applyEgress(found, { mode: "strict", allowDomains: [egressProxyHost] });
            },
          }
        : {}),
      installLayerTools: createLayerToolInstaller(() => ctx.installFiles()),
    });

    const processes = createExecProcessSessions({
      run: (handle, command, opts) =>
        exec(handle.id, command, opts?.timeoutMs ? Math.ceil(opts.timeoutMs / 1000) : ctx.defaultTimeoutSec),
    });
    const fileOps = createExecFileOps({
      label: "tangle",
      exec: (id, script, timeoutSec) => exec(id, script, timeoutSec),
      writeInline: (id, abs, data) => writeAbsBytes(id, abs, data),
    });
    const exported = createExecExport({
      label: "tangle",
      exec: (id, script, timeoutSec) => exec(id, script, timeoutSec),
      readAbsBytes,
      defaultHomeDir: HOME_DIR,
      ephemeralCredentialPrefixes: ephemeralCredLinkPaths(ctx.credentialPaths).map(({ rel }) => rel),
    });
    const blobStaging = createBackendBlobStaging(
      "tangle",
      (id, script, timeoutSec) => exec(id, script, timeoutSec),
      ctx.blobStaging,
    );

    const sandbox: Sandbox = {
      profile: {
        backend: "tangle",
        writablePersistence: "resident_disk",
        processSessions: true,
        parksOnTeardown: true,
        sizesMemory: true,
        egressEnforcement: egressProxyHost ? "domain" : "none",
        spec: {
          os: "Tangle Linux sandbox. Files stay when the sandbox is stopped.",
          homeDir: HOME_DIR,
          workdir: base.workspaceDir,
        },
      },
      ...processes,
      ...fileOps,
      ...exported,
      ...(blobStaging ?? {}),
      provision: async (scope, opts) => {
        egressByScope.set(scope, tanglePolicy(opts?.egress, egressProxyHost));
        try {
          if (!opts?.scratch && opts?.memoryGb) {
            const name = sandboxScopeName("qm", scope);
            const existing = await findByName(name);
            if (existing) refuseMemoryChange(existing, opts.memoryGb);
          }
          return await base.provision(scope, opts);
        } finally {
          egressByScope.delete(scope);
        }
      },
      run: base.run,
      writeFileBytes: base.writeFileBytes,
      writeFile: base.writeFile,
      readFileBytes: base.readFileBytes,
      readFile: base.readFile,
      teardown: async (handle: SandboxHandle, opts?: TeardownOptions) => {
        if (handle.scratch || opts?.destroy) return base.teardown(handle, opts);
        if (opts?.keepWarm) return;
        const found = await findByName(handle.id);
        if (found && found.status === "running") await stopById(found.id);
      },
      destroyScope: (scope) => deleteByName(sandboxScopeName("qm", scope)),
      computerStatus: async (scope) => {
        const name = sandboxScopeName("qm", scope);
        const found = await findByName(name);
        if (!found)
          return { machine: name, provisioned: false, guestResponsive: false, lifecycleState: "paused" as const };
        if (found.status !== "running")
          return {
            machine: name,
            provisioned: true,
            guestResponsive: false,
            lifecycleState: "paused" as const,
            listed: found.status,
          };
        const probe = await spawn(found.id, "true", 15).catch((error: unknown) => ({
          stdout: "",
          stderr: errMessage(error),
          code: 1,
          timedOut: false,
        }));
        return {
          machine: name,
          provisioned: true,
          guestResponsive: probe.code === 0,
          lifecycleState: "running" as const,
          ...(probe.code === 0 ? {} : { probeError: probe.stderr || `exit ${probe.code}` }),
        };
      },
      restartComputer: async (scope, memoryGb) => {
        const name = sandboxScopeName("qm", scope);
        const found = await findByName(name);
        if (!found) throw new Error(`tangle sandbox ${name}: not found`);
        refuseMemoryChange(found, memoryGb);
        if (found.status === "running") await stopById(found.id);
        const current = await readSandbox(found.id);
        if (!current) throw new Error(`tangle sandbox ${name}: not found`);
        await resumeSandbox(current);
      },
    };
    return sandbox;
  },
};

function tanglePolicy(
  egress: { allowedHosts: string[]; denyAll?: boolean; deniedHosts?: string[] } | undefined,
  proxyHost: string | undefined,
): TangleEgressPolicy | undefined {
  if (proxyHost) return { mode: "strict", allowDomains: [proxyHost] };
  if (!egress) return undefined;
  if (egress.denyAll) return { mode: "blocked" };
  if (egress.allowedHosts.length === 0) return undefined;
  return { mode: "strict", allowDomains: egress.allowedHosts.slice(0, ALLOW_DOMAINS_MAX) };
}

function existingMemoryMb(info: TangleSandbox): number | undefined {
  const resources = (info as TangleSandbox & { resources?: { memoryMB?: number } }).resources;
  return typeof resources?.memoryMB === "number" ? resources.memoryMB : undefined;
}

export default provider;
