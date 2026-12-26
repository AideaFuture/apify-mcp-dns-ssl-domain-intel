/**
 * Zero-dependency Apify Actor entrypoint for `apify-mcp-dns-ssl-domain-intel`.
 *
 * Talks directly to Apify REST API v2 via native Node.js `fetch`:
 * - GET  /v2/key-value-stores/:id/records/INPUT
 * - POST /v2/datasets/:id/items
 * - POST /v2/actor-runs/:runId/charge (with mandatory `idempotency-key`)
 *
 * Also supports local CLI execution via `--local` (optionally `--input='<json>'`).
 */

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import { mapWithConcurrency } from "./doh-client.mjs";
import { auditDomain } from "./auditor.mjs";

export const CHARGE_EVENT_NAME = "domain-audited";
export const DEFAULT_LOCAL_INPUT = Object.freeze({
  domains: ["github.com"],
  checkTls: true,
  checkSecurityTxt: true,
  concurrency: 5,
  timeoutMs: 6000,
  includeMarkdownSummary: true,
});

export function createApifyRestClient(env = process.env, fetchImpl = globalThis.fetch) {
  const apiBase = (env.APIFY_API_BASE_URL || "https://api.apify.com").replace(/\/+$/, "");
  const token = env.APIFY_TOKEN || "";
  const kvsId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || "";
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || "";
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || "";
  const isCloud = Boolean(token && datasetId);

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  });

  return {
    isCloud,
    async getInput() {
      if (!isCloud || !kvsId) return null;
      const res = await fetchImpl(
        `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvsId)}/records/INPUT`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`Failed to fetch INPUT (HTTP ${res.status})`);
      return await res.json();
    },

    async pushData(item) {
      if (!isCloud) return;
      const items = Array.isArray(item) ? item : [item];
      const res = await fetchImpl(
        `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`,
        {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(items),
        },
      );
      if (!res.ok) throw new Error(`Failed to push dataset item (HTTP ${res.status})`);
    },

    async charge({ eventName = CHARGE_EVENT_NAME, count = 1 }) {
      if (!isCloud || !runId) return { eventChargeLimitReached: false, chargedEventCount: 0 };
      const idempotencyKey = `${new Date().toISOString()}-${crypto.randomUUID()}`;
      const res = await fetchImpl(
        `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`,
        {
          method: "POST",
          headers: {
            ...authHeaders(),
            "idempotency-key": idempotencyKey,
          },
          body: JSON.stringify({ eventName, count }),
        },
      );
      if (!res.ok) throw new Error(`PPE charge failed (HTTP ${res.status})`);
      const payload = await res.json().catch(() => ({}));
      return {
        eventChargeLimitReached: Boolean(payload?.data?.eventChargeLimitReached),
        chargedEventCount: payload?.data?.chargedCount ?? count,
      };
    },
  };
}

export async function runDomainIntel(rawInput, deps = {}) {
  const domains = Array.isArray(rawInput?.domains)
    ? Array.from(new Set(rawInput.domains.map((d) => String(d).trim()).filter(Boolean))).slice(0, 100)
    : [];

  if (domains.length === 0) {
    throw new Error("Input 'domains' must be a non-empty array of public domains or URLs.");
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const auditFn = deps.auditDomain || auditDomain;
  const log = deps.log || console;

  const options = {
    checkTls: rawInput?.checkTls !== false,
    checkSecurityTxt: rawInput?.checkSecurityTxt !== false,
    timeoutMs: Math.max(1000, Math.min(20_000, Number(rawInput?.timeoutMs) || 6000)),
    includeMarkdownSummary: rawInput?.includeMarkdownSummary !== false,
    fetchImpl: deps.fetchImpl,
    resolveDomainDns: deps.resolveDomainDns,
    inspectTlsCertificate: deps.inspectTlsCertificate,
    fetchSecurityTxt: deps.fetchSecurityTxt,
    securityTxtFetchImpl: deps.securityTxtFetchImpl,
    nowMs: deps.nowMs,
  };

  const concurrency = Math.max(1, Math.min(15, Number(rawInput?.concurrency) || 5));

  const outcomes = await mapWithConcurrency(domains, concurrency, async (raw) => {
    try {
      const record = await auditFn(raw, options);
      return { ok: true, record };
    } catch (err) {
      return {
        ok: false,
        error: {
          input: raw,
          errorCode: err?.code || "ERROR",
          errorMessage: err?.message || String(err),
        },
      };
    }
  });

  const results = [];
  const errors = [];
  let chargedCount = 0;
  let limitReached = false;

  for (const out of outcomes) {
    if (!out.ok) {
      errors.push(out.error);
      log.warn?.(`[domain-intel] Failed ${out.error.input} (${out.error.errorCode}): ${out.error.errorMessage}`);
      continue;
    }

    await pushData(out.record);
    results.push(out.record);

    // Honest billing: charge ONLY for completed ok audits (never charge SSRF-blocked or invalid inputs).
    if (out.record.status === "ok") {
      const chargeRes = await charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
      chargedCount += 1;
      if (chargeRes?.eventChargeLimitReached) {
        limitReached = true;
        log.info?.(`[domain-intel] Charge limit reached after ${chargedCount} domain(s); stopping.`);
        break;
      }
    }
  }

  return { results, errors, chargedCount, limitReached };
}

async function main() {
  const isLocal = process.argv.includes("--local");
  if (isLocal) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const summary = await runDomainIntel(input, {
      pushData: async (item) => console.log(JSON.stringify(item, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] audited=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount}`,
    );
    if (summary.results.length === 0 && summary.errors.length > 0) process.exitCode = 1;
    return;
  }

  const client = createApifyRestClient(process.env);
  const input = (await client.getInput()) || DEFAULT_LOCAL_INPUT;
  const summary = await runDomainIntel(input, {
    pushData: (item) => client.pushData(item),
    charge: (ev) => client.charge(ev),
    log: {
      info: (m) => console.log(m),
      warn: (m) => console.warn(m),
    },
  });
  console.log(
    `[done] audited=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount} limitReached=${summary.limitReached}`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
