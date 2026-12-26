/**
 * Pure HTTP DNS-over-HTTPS (DoH) client supporting Cloudflare DNS & Google DNS fallback.
 * Hardcoded resolver allowlist prevents arbitrary URL fetching.
 */

const DOH_ENDPOINTS = Object.freeze([
  { name: "cloudflare-dns", base: "https://cloudflare-dns.com/dns-query" },
  { name: "dns.google", base: "https://dns.google/resolve" },
]);

const DNS_TYPE_CODES = Object.freeze({
  A: 1,
  NS: 2,
  CNAME: 5,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  CAA: 257,
});

/**
 * Decode DoH TXT record data by concatenating quoted segments (`"v=spf1 " "include:a ~all"`).
 */
export function unquoteTxtData(rawData) {
  const s = String(rawData ?? "").trim();
  if (!s) return "";
  const segments = [];
  const re = /"((?:\\.|[^"\\])*)"/g;
  let match;
  while ((match = re.exec(s)) !== null) {
    segments.push(match[1].replace(/\\(["\\])/g, "$1"));
  }
  if (segments.length > 0) return segments.join("");
  return s.replace(/^"|"$/g, "");
}

export function parseMxData(rawData) {
  const m = String(rawData ?? "").trim().match(/^(\d+)\s+(.+)$/);
  if (!m) return null;
  return {
    priority: Number(m[1]),
    exchange: m[2].replace(/\.+$/, "").toLowerCase(),
  };
}

export function parseCaaData(rawData) {
  const m = String(rawData ?? "").trim().match(/^(\d+)\s+(issue|issuewild|iodef)\s+"?([^"]*)"?$/i);
  if (!m) return null;
  return {
    flags: Number(m[1]),
    tag: m[2].toLowerCase(),
    value: m[3].trim(),
  };
}

/**
 * Perform one DoH query with Cloudflare primary and Google DNS fallback.
 */
export async function queryDoh(name, type, { fetchImpl = globalThis.fetch, timeoutMs = 6000 } = {}) {
  const upperType = String(type).toUpperCase();
  const expectedCode = DNS_TYPE_CODES[upperType];
  if (!expectedCode) {
    throw new Error(`Unsupported DNS record type: ${upperType}`);
  }

  let lastError = null;
  for (const endpoint of DOH_ENDPOINTS) {
    const url = `${endpoint.base}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(upperType)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method: "GET",
        headers: {
          Accept: "application/dns-json",
          "User-Agent": "apify-mcp-dns-ssl-domain-intel/1.0 (+https://apify.com)",
        },
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`DoH ${endpoint.name} HTTP ${res.status}`);
      }
      const json = await res.json();
      const answers = Array.isArray(json?.Answer) ? json.Answer : [];
      const matching = answers
        .filter((a) => Number(a?.type) === expectedCode && typeof a?.data === "string")
        .map((a) => a.data.trim());

      return {
        resolver: endpoint.name,
        status: Number.isInteger(json?.Status) ? json.Status : 0,
        ad: Boolean(json?.AD),
        answers: matching,
      };
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error(`All DoH resolvers failed for ${name} ${upperType}`);
}

/**
 * Collect full DNS intelligence snapshot for a validated domain.
 */
export async function resolveDomainDns(domain, options = {}) {
  const [aRes, aaaaRes, mxRes, txtRes, nsRes, caaRes, dmarcRes, mtaStsRes, bimiRes] = await Promise.all([
    queryDoh(domain, "A", options),
    queryDoh(domain, "AAAA", options),
    queryDoh(domain, "MX", options),
    queryDoh(domain, "TXT", options),
    queryDoh(domain, "NS", options),
    queryDoh(domain, "CAA", options),
    queryDoh(`_dmarc.${domain}`, "TXT", options),
    queryDoh(`_mta-sts.${domain}`, "TXT", options),
    queryDoh(`default._bimi.${domain}`, "TXT", options),
  ]);

  const mx = mxRes.answers.map(parseMxData).filter(Boolean).sort((x, y) => x.priority - y.priority);
  const caa = caaRes.answers.map(parseCaaData).filter(Boolean);
  const ns = nsRes.answers.map((s) => s.replace(/\.+$/, "").toLowerCase());
  const txt = txtRes.answers.map(unquoteTxtData).filter(Boolean);
  const dmarcTxt = dmarcRes.answers.map(unquoteTxtData).filter(Boolean);
  const mtaStsTxt = mtaStsRes.answers.map(unquoteTxtData).filter(Boolean);
  const bimiTxt = bimiRes.answers.map(unquoteTxtData).filter(Boolean);

  return {
    resolver: aRes.resolver,
    dnssecValidated: Boolean(aRes.ad),
    a: aRes.answers,
    aaaa: aaaaRes.answers,
    mx,
    ns,
    caa,
    txt,
    dmarcTxt,
    mtaStsTxt,
    bimiTxt,
  };
}

/**
 * Run async worker over items with bounded concurrency while preserving output order.
 */
export async function mapWithConcurrency(items, limit, worker) {
  const concurrency = Math.max(1, Math.min(15, Number(limit) || 5));
  const results = new Array(items.length);
  let nextIdx = 0;

  async function runWorker() {
    while (true) {
      const idx = nextIdx++;
      if (idx >= items.length) break;
      results[idx] = await worker(items[idx], idx);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => runWorker());
  await Promise.all(workers);
  return results;
}
