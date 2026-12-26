import test from "node:test";
import assert from "node:assert/strict";
import { isBlockedIp, normalizeDomain, partitionResolvedIps } from "../src/domain-guard.mjs";
import {
  mapWithConcurrency,
  parseCaaData,
  parseMxData,
  queryDoh,
  resolveDomainDns,
  unquoteTxtData,
} from "../src/doh-client.mjs";
import { fingerprintProviders } from "../src/provider-fingerprinter.mjs";
import { analyzeDmarc, analyzeSpf, evaluateEmailSecurity } from "../src/email-security.mjs";
import {
  fetchSecurityTxt,
  hostnameMatchesSan,
  inspectTlsCertificate,
  parseSecurityTxt,
} from "../src/tls-and-securitytxt.mjs";
import { auditDomain } from "../src/auditor.mjs";
import { CHARGE_EVENT_NAME, createApifyRestClient, runDomainIntel } from "../src/main.mjs";

const FIXED_NOW_MS = Date.parse("2026-12-26T00:00:00.000Z");

function makeJsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

// 1. Domain guard & SSRF protection
test("normalizeDomain accepts bare domains/URLs and normalizes case, port, path, trailing dot", () => {
  assert.deepEqual(normalizeDomain("GITHUB.COM."), { ok: true, domain: "github.com" });
  assert.deepEqual(normalizeDomain("https://Sub.Example.com:8443/pricing?a=1#top"), {
    ok: true,
    domain: "sub.example.com",
  });
  assert.deepEqual(normalizeDomain("example.com/foo"), { ok: true, domain: "example.com" });
});

test("normalizeDomain blocks localhost, internal suffixes, raw IPs, non-http schemes, and bad labels", () => {
  assert.equal(normalizeDomain("localhost").errorCode, "SSRF_HOST_BLOCKED");
  assert.equal(normalizeDomain("api.internal").errorCode, "SSRF_HOST_BLOCKED");
  assert.equal(normalizeDomain("printer.local").errorCode, "SSRF_HOST_BLOCKED");
  assert.equal(normalizeDomain("127.0.0.1").errorCode, "IP_LITERAL_BLOCKED");
  assert.equal(normalizeDomain("169.254.169.254").errorCode, "IP_LITERAL_BLOCKED");
  assert.equal(normalizeDomain("http://[::1]:8080/").errorCode, "IP_LITERAL_BLOCKED");
  assert.equal(normalizeDomain("ftp://example.com").errorCode, "DISALLOWED_SCHEME");
  assert.equal(normalizeDomain("intranet").errorCode, "INVALID_FQDN");
  assert.equal(normalizeDomain("-bad.example.com").errorCode, "INVALID_LABEL");
  assert.equal(normalizeDomain("foo.123").errorCode, "INVALID_TLD");
});

test("isBlockedIp detects RFC1918, loopback, link-local, CGNAT, IPv6 ULA, and IPv4-mapped IPv6", () => {
  for (const priv of [
    "10.0.0.1",
    "172.16.0.5",
    "192.168.1.10",
    "127.0.0.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "::1",
    "fc00::1",
    "fd12::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
  ]) {
    assert.equal(isBlockedIp(priv), true, `Expected blocked: ${priv}`);
  }
  assert.equal(isBlockedIp("93.184.216.34"), false);
  assert.equal(isBlockedIp("2606:2800:220:1:248:1893:25c8:1946"), false);

  const part = partitionResolvedIps(["10.0.0.2", "93.184.216.34", "169.254.169.254"]);
  assert.deepEqual(part.publicIps, ["93.184.216.34"]);
  assert.deepEqual(part.blockedIps, ["10.0.0.2", "169.254.169.254"]);
});

// 2. DoH client parsing & fallback
test("unquoteTxtData concatenates multi-segment TXT records cleanly", () => {
  assert.equal(
    unquoteTxtData('"v=spf1 " "include:_spf.google.com ~all"'),
    "v=spf1 include:_spf.google.com ~all",
  );
  assert.equal(unquoteTxtData('"hello \\"world\\""'), 'hello "world"');
});

test("parseMxData and parseCaaData extract structured DNS fields", () => {
  assert.deepEqual(parseMxData("10 ASPMX.L.GOOGLE.COM."), { priority: 10, exchange: "aspmx.l.google.com" });
  assert.deepEqual(parseCaaData('0 issue "letsencrypt.org"'), { flags: 0, tag: "issue", value: "letsencrypt.org" });
  assert.deepEqual(parseCaaData('0 iodef "mailto:sec@example.com"'), {
    flags: 0,
    tag: "iodef",
    value: "mailto:sec@example.com",
  });
});

test("queryDoh falls back to dns.google when cloudflare-dns fails", async () => {
  const called = [];
  const res = await queryDoh("example.com", "A", {
    fetchImpl: async (url) => {
      called.push(url);
      if (url.includes("cloudflare-dns.com")) return makeJsonResponse(503, {});
      return makeJsonResponse(200, { Status: 0, AD: true, Answer: [{ type: 1, data: "93.184.216.34" }] });
    },
  });
  assert.equal(called.length, 2);
  assert.equal(res.resolver, "dns.google");
  assert.equal(res.dnssecValidated ?? res.ad, true);
  assert.deepEqual(res.answers, ["93.184.216.34"]);
});

test("resolveDomainDns parses A/AAAA/MX/TXT/NS/CAA/DMARC/MTA-STS/BIMI records", async () => {
  const dns = await resolveDomainDns("example.com", {
    fetchImpl: async (url) => {
      const u = new URL(url);
      const n = u.searchParams.get("name");
      const t = u.searchParams.get("type");
      if (n === "example.com" && t === "A") return makeJsonResponse(200, { Answer: [{ type: 1, data: "93.184.216.34" }] });
      if (n === "example.com" && t === "MX") {
        return makeJsonResponse(200, {
          Answer: [
            { type: 15, data: "20 alt1.aspmx.l.google.com." },
            { type: 15, data: "1 aspmx.l.google.com." },
          ],
        });
      }
      if (n === "example.com" && t === "TXT") {
        return makeJsonResponse(200, { Answer: [{ type: 16, data: '"v=spf1 include:_spf.google.com -all"' }] });
      }
      if (n === "example.com" && t === "NS") {
        return makeJsonResponse(200, { Answer: [{ type: 2, data: "ada.ns.cloudflare.com." }] });
      }
      if (n === "example.com" && t === "CAA") {
        return makeJsonResponse(200, { Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }] });
      }
      if (n === "_dmarc.example.com") {
        return makeJsonResponse(200, {
          Answer: [{ type: 16, data: '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"' }],
        });
      }
      if (n === "_mta-sts.example.com") {
        return makeJsonResponse(200, { Answer: [{ type: 16, data: '"v=STSv1; id=20260101"' }] });
      }
      if (n === "default._bimi.example.com") {
        return makeJsonResponse(200, { Answer: [{ type: 16, data: '"v=BIMI1; l=https://example.com/logo.svg"' }] });
      }
      return makeJsonResponse(200, { Answer: [] });
    },
  });
  assert.equal(dns.mx[0].priority, 1);
  assert.deepEqual(dns.ns, ["ada.ns.cloudflare.com"]);
  assert.equal(dns.caa[0].value, "letsencrypt.org");
  assert.equal(dns.dmarcTxt.length, 1);
  assert.equal(dns.mtaStsTxt.length, 1);
  assert.equal(dns.bimiTxt.length, 1);
});

// 3. Provider fingerprinting
test("fingerprintProviders detects Cloudflare, Google Workspace, SendGrid, and Vercel without false Resend hit", () => {
  const providers = fingerprintProviders(
    {
      ns: ["ada.ns.cloudflare.com"],
      mx: [{ priority: 1, exchange: "aspmx.l.google.com" }],
      txt: ["v=spf1 include:_spf.google.com include:sendgrid.net include:amazonses.com -all"],
    },
    { "x-vercel-id": "iad1::abc", "cf-ray": "123-IAD" },
  );
  assert.deepEqual(providers.dns, ["Cloudflare"]);
  assert.ok(providers.email.includes("Google Workspace"));
  assert.ok(providers.email.includes("SendGrid"));
  assert.ok(providers.email.includes("Amazon SES"));
  assert.equal(providers.email.includes("Resend"), false);
  assert.ok(providers.hostingCdn.includes("Cloudflare"));
  assert.ok(providers.hostingCdn.includes("Vercel"));
});

// 4. Email security engine
test("evaluateEmailSecurity gives 100/A for hardened SPF+DMARC+MTA-STS+BIMI+CAA domain", () => {
  const res = evaluateEmailSecurity(
    {
      txt: ["v=spf1 include:_spf.google.com -all"],
      dmarcTxt: ["v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com"],
      mtaStsTxt: ["v=STSv1; id=20261201"],
      bimiTxt: ["v=BIMI1; l=https://example.com/logo.svg"],
      caa: [{ flags: 0, tag: "issue", value: "letsencrypt.org" }],
    },
    "example.com",
  );
  assert.equal(res.score, 100);
  assert.equal(res.grade, "A");
  assert.equal(res.issues.length, 0);
});

test("analyzeSpf detects +all, deprecated ptr, duplicate records, and >10 lookup limit", () => {
  const passAll = analyzeSpf(["v=spf1 +all"]);
  assert.equal(passAll.allQualifier, "+");

  const dup = analyzeSpf(["v=spf1 -all", "v=spf1 ~all"]);
  assert.equal(dup.duplicateError, true);

  const many = analyzeSpf([
    "v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com include:j.com ptr mx -all",
  ]);
  assert.equal(many.dnsLookupCount, 12);
  assert.equal(many.exceedsLookupLimit, true);
  assert.equal(many.hasDeprecatedPtr, true);
});

test("analyzeDmarc parses p=none, partial pct, missing rua, and duplicate DMARC records", () => {
  const parsed = analyzeDmarc(["v=DMARC1; p=quarantine; pct=50; adkim=s; aspf=s"]);
  assert.equal(parsed.policy, "quarantine");
  assert.equal(parsed.pct, 50);
  assert.equal(parsed.adkim, "s");
  assert.deepEqual(parsed.rua, []);

  const dup = analyzeDmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"]);
  assert.equal(dup.duplicateError, true);
});

test("evaluateEmailSecurity penalizes +all, >10 lookups, p=none, and missing CAA", () => {
  const res = evaluateEmailSecurity(
    {
      txt: ["v=spf1 +all"],
      dmarcTxt: ["v=DMARC1; p=none"],
      caa: [],
    },
    "weak.example",
  );
  assert.ok(res.issues.some((i) => i.code === "SPF_PASS_ALL"));
  assert.ok(res.issues.some((i) => i.code === "DMARC_POLICY_NONE"));
  assert.ok(res.issues.some((i) => i.code === "DMARC_NO_RUA"));
  assert.ok(res.issues.some((i) => i.code === "CAA_MISSING"));
  assert.equal(res.grade, "F");
});

// 5. TLS & security.txt
test("hostnameMatchesSan supports exact and single-level wildcard SANs without over-matching", () => {
  assert.equal(hostnameMatchesSan("api.example.com", ["*.example.com"]), true);
  assert.equal(hostnameMatchesSan("a.b.example.com", ["*.example.com"]), false);
  assert.equal(hostnameMatchesSan("example.com", ["*.example.com"]), false);
  assert.equal(hostnameMatchesSan("example.com", [], "example.com"), true);
});

test("inspectTlsCertificate refuses private/loopback target IPs (SSRF guard)", async () => {
  await assert.rejects(
    () => inspectTlsCertificate("example.com", "169.254.169.254"),
    /SSRF|blocked/i,
  );
  await assert.rejects(
    () => inspectTlsCertificate("example.com", "127.0.0.1"),
    /SSRF|blocked/i,
  );
});

test("parseSecurityTxt validates active and expired RFC 9116 files", () => {
  const active = parseSecurityTxt(
    "# comment\nContact: mailto:sec@example.com\nExpires: 2027-12-31T00:00:00Z\nPolicy: https://example.com/policy\n",
    FIXED_NOW_MS,
  );
  assert.equal(active.found, true);
  assert.equal(active.valid, true);
  assert.equal(active.expired, false);
  assert.deepEqual(active.contacts, ["mailto:sec@example.com"]);

  const expired = parseSecurityTxt(
    "Contact: mailto:sec@example.com\nExpires: 2025-01-01T00:00:00Z\n",
    FIXED_NOW_MS,
  );
  assert.equal(expired.found, true);
  assert.equal(expired.valid, false);
  assert.equal(expired.expired, true);
});

test("fetchSecurityTxt ignores HTML 404/catch-all pages", async () => {
  const res = await fetchSecurityTxt("example.com", {
    fetchImpl: async () =>
      new Response("<html><body>Not found</body></html>", {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
      }),
    nowMs: FIXED_NOW_MS,
  });
  assert.equal(res.found, false);
  assert.equal(res.valid, false);
});

// 6. End-to-end auditDomain & scoring
test("auditDomain scores strong domain as A / low risk with compact markdown summary", async () => {
  const digest = await auditDomain("https://github.com/features", {
    nowMs: FIXED_NOW_MS,
    resolveDomainDns: async () => ({
      resolver: "cloudflare-dns",
      dnssecValidated: true,
      a: ["140.82.121.4"],
      aaaa: [],
      mx: [{ priority: 1, exchange: "aspmx.l.google.com" }],
      ns: ["dns1.awsdns-01.com"],
      caa: [{ flags: 0, tag: "issue", value: "sectigo.com" }],
      txt: ["v=spf1 include:_spf.google.com -all"],
      dmarcTxt: ["v=DMARC1; p=reject; rua=mailto:dmarc@github.com"],
      mtaStsTxt: ["v=STSv1; id=123"],
      bimiTxt: ["v=BIMI1; l=https://github.com/logo.svg"],
    }),
    inspectTlsCertificate: async () => ({
      reachable: true,
      valid: true,
      authorized: true,
      hostnameMatch: true,
      expired: false,
      issuer: "Sectigo Limited",
      daysUntilExpiry: 90,
      protocol: "TLSv1.3",
      cipher: "TLS_AES_128_GCM_SHA256",
    }),
    fetchSecurityTxt: async () => ({
      found: true,
      valid: true,
      expired: false,
      contacts: ["https://bounty.github.com"],
      headers: { server: "github.com" },
    }),
  });
  assert.equal(digest.domain, "github.com");
  assert.equal(digest.status, "ok");
  assert.equal(digest.domainHealthScore, 100);
  assert.equal(digest.grade, "A");
  assert.equal(digest.riskLevel, "low");
  assert.ok(digest.providers.hostingCdn.includes("GitHub Pages"));
  assert.match(digest.tokenOptimizedMarkdown, /github\.com/);
});

test("auditDomain flags expiring cert, TLSv1.0 downgrade, mismatch SAN, and private DNS answers", async () => {
  const digest = await auditDomain("rebind.example.com", {
    nowMs: FIXED_NOW_MS,
    resolveDomainDns: async () => ({
      resolver: "cloudflare-dns",
      dnssecValidated: false,
      a: ["10.0.0.99", "93.184.216.34"],
      aaaa: [],
      mx: [],
      ns: [],
      caa: [],
      txt: [],
      dmarcTxt: [],
      mtaStsTxt: [],
      bimiTxt: [],
    }),
    inspectTlsCertificate: async () => ({
      reachable: true,
      valid: false,
      authorized: false,
      authorizationError: "DEPTH_ZERO_SELF_SIGNED_CERT",
      hostnameMatch: false,
      expired: false,
      issuer: "Self-Signed",
      daysUntilExpiry: 5,
      protocol: "TLSv1",
      cipher: "AES128-SHA",
    }),
    fetchSecurityTxt: async () => ({
      found: true,
      valid: false,
      expired: true,
      expires: "2024-01-01T00:00:00Z",
      headers: {},
    }),
  });
  assert.equal(digest.riskLevel, "critical");
  assert.equal(digest.grade, "F");
  assert.ok(digest.issues.some((i) => i.code === "PRIVATE_DNS_ANSWER_BLOCKED"));
  assert.ok(digest.issues.some((i) => i.code === "TLS_EXPIRING_CRITICAL"));
  assert.ok(digest.issues.some((i) => i.code === "TLS_HOSTNAME_MISMATCH"));
  assert.ok(digest.issues.some((i) => i.code === "TLS_UNTRUSTED_CHAIN"));
  assert.ok(digest.issues.some((i) => i.code === "TLS_DEPRECATED_PROTOCOL"));
  assert.ok(digest.issues.some((i) => i.code === "SECURITY_TXT_EXPIRED"));
});

test("auditDomain returns blocked without calling DoH for SSRF/IP inputs", async () => {
  let dnsCalled = false;
  const res = await auditDomain("http://169.254.169.254/latest/meta-data", {
    resolveDomainDns: async () => {
      dnsCalled = true;
      return {};
    },
  });
  assert.equal(res.status, "blocked");
  assert.equal(dnsCalled, false);
});

// 7. Runner, concurrency, PPE billing & Apify REST client
test("mapWithConcurrency caps concurrent workers and preserves ordering", async () => {
  let active = 0;
  let maxSeen = 0;
  const out = await mapWithConcurrency([1, 2, 3, 4, 5], 2, async (n) => {
    active += 1;
    maxSeen = Math.max(maxSeen, active);
    await new Promise((r) => setTimeout(r, 10));
    active -= 1;
    return n * 2;
  });
  assert.deepEqual(out, [2, 4, 6, 8, 10]);
  assert.ok(maxSeen <= 2);
});

test("runDomainIntel charges only ok audits and stops at eventChargeLimitReached", async () => {
  const charges = [];
  const pushed = [];
  const summary = await runDomainIntel(
    { domains: ["localhost", "good.example.com", "fail.example.com", "second.example.com"] },
    {
      auditDomain: async (raw) => {
        if (raw === "localhost") return { input: raw, domain: null, status: "blocked", errorCode: "SSRF_HOST_BLOCKED" };
        if (raw === "fail.example.com") throw new Error("DoH failure");
        return { domain: raw, status: "ok", domainHealthScore: 95 };
      },
      pushData: async (item) => pushed.push(item),
      charge: async (ev) => {
        charges.push(ev);
        return { eventChargeLimitReached: false };
      },
      log: { info() {}, warn() {} },
    },
  );
  assert.equal(summary.results.length, 3); // blocked + 2 ok pushed to dataset
  assert.equal(summary.errors.length, 1); // fail skipped
  assert.equal(summary.chargedCount, 2); // only 2 ok charged!
  assert.equal(charges.every((c) => c.eventName === CHARGE_EVENT_NAME && c.count === 1), true);

  const limited = await runDomainIntel(
    { domains: ["a.example.com", "b.example.com"] },
    {
      auditDomain: async (raw) => ({ domain: raw, status: "ok", domainHealthScore: 90 }),
      charge: async () => ({ eventChargeLimitReached: true }),
      log: { info() {}, warn() {} },
    },
  );
  assert.equal(limited.limitReached, true);
  assert.equal(limited.chargedCount, 1);
});

test("createApifyRestClient sends Bearer token and idempotency-key on charge", async () => {
  const seen = [];
  const client = createApifyRestClient(
    {
      APIFY_API_BASE_URL: "https://api.apify.com",
      APIFY_TOKEN: "tok_domain_999",
      APIFY_DEFAULT_KEY_VALUE_STORE_ID: "kvs_d",
      APIFY_DEFAULT_DATASET_ID: "ds_d",
      APIFY_ACTOR_RUN_ID: "run_d",
    },
    async (url, init) => {
      seen.push({ url, init });
      if (url.endsWith("/INPUT")) return makeJsonResponse(200, { domains: ["github.com"] });
      if (url.endsWith("/charge")) return makeJsonResponse(200, { data: { chargedCount: 1, eventChargeLimitReached: false } });
      return makeJsonResponse(201, {});
    },
  );
  assert.equal(client.isCloud, true);
  assert.deepEqual(await client.getInput(), { domains: ["github.com"] });
  await client.pushData({ domain: "github.com" });
  const c = await client.charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
  assert.equal(c.chargedEventCount, 1);
  assert.equal(seen[2].init.headers.Authorization, "Bearer tok_domain_999");
  assert.ok(seen[2].init.headers["idempotency-key"].length > 10);
});
