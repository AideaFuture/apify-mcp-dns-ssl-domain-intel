/**
 * Native Node.js TLS certificate inspector & RFC 9116 /.well-known/security.txt parser.
 * Connects strictly to SSRF-validated public IPs with SNI servername pinning.
 */

import tls from "node:tls";
import { isBlockedIp } from "./domain-guard.mjs";

const MS_PER_DAY = 86_400_000;
const SECURITY_TXT_MAX_BYTES = 64 * 1024;

function parseSanList(subjectAltName) {
  if (typeof subjectAltName !== "string" || !subjectAltName.trim()) return [];
  return subjectAltName
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.startsWith("DNS:"))
    .map((entry) => entry.slice(4).trim().toLowerCase());
}

export function hostnameMatchesSan(domain, sanList = [], commonName = "") {
  const host = String(domain).toLowerCase();
  const candidates = sanList.length > 0 ? sanList : commonName ? [commonName.toLowerCase()] : [];
  for (const pat of candidates) {
    if (pat === host) return true;
    if (pat.startsWith("*.")) {
      const suffix = pat.slice(1); // `.example.com`
      if (host.endsWith(suffix) && host.slice(0, -suffix.length).indexOf(".") === -1 && host.length > suffix.length) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Inspect live TLS certificate on port 443 via a pre-validated public IP.
 */
export async function inspectTlsCertificate(domain, targetIp, { timeoutMs = 6000, nowMs = Date.now() } = {}) {
  if (!targetIp || isBlockedIp(targetIp)) {
    throw Object.assign(new Error(`TLS target IP blocked or missing: ${targetIp}`), {
      code: "SSRF_IP_BLOCKED",
    });
  }

  return await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, arg) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      fn(arg);
    };

    const socket = tls.connect({
      host: targetIp,
      port: 443,
      servername: domain,
      rejectUnauthorized: false,
      minVersion: "TLSv1",
    });

    socket.setTimeout(timeoutMs, () => {
      finish(reject, Object.assign(new Error(`TLS timeout after ${timeoutMs}ms`), { code: "TLS_TIMEOUT" }));
    });

    socket.once("error", (err) => {
      finish(reject, err);
    });

    socket.once("secureConnect", () => {
      try {
        const cert = socket.getPeerCertificate(false);
        const protocol = socket.getProtocol() || null;
        const cipherInfo = socket.getCipher() || null;
        const validTo = cert?.valid_to ? new Date(cert.valid_to).toISOString() : null;
        const validFrom = cert?.valid_from ? new Date(cert.valid_from).toISOString() : null;
        const daysUntilExpiry = validTo ? Math.floor((Date.parse(validTo) - nowMs) / MS_PER_DAY) : null;
        const san = parseSanList(cert?.subjectaltname);
        const cn = cert?.subject?.CN || null;
        const issuer = cert?.issuer?.O || cert?.issuer?.CN || null;
        const hostnameMatch = hostnameMatchesSan(domain, san, cn);
        const expired = daysUntilExpiry !== null ? daysUntilExpiry < 0 : false;
        const valid = Boolean(socket.authorized && hostnameMatch && !expired);

        finish(resolve, {
          reachable: true,
          valid,
          authorized: Boolean(socket.authorized),
          authorizationError: socket.authorizationError || null,
          hostnameMatch,
          expired,
          subjectCn: cn,
          issuer,
          san: san.slice(0, 12),
          validFrom,
          validTo,
          daysUntilExpiry,
          protocol,
          cipher: cipherInfo?.name || null,
        });
      } catch (err) {
        finish(reject, err);
      }
    });
  });
}

/**
 * Parse RFC 9116 security.txt body into structured metadata.
 */
export function parseSecurityTxt(rawText, nowMs = Date.now()) {
  const lines = String(rawText ?? "").split(/\r?\n/);
  const contacts = [];
  const canonical = [];
  let expires = null;
  let policy = null;
  let encryption = null;
  let preferredLanguages = null;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const field = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!value) continue;

    if (field === "contact") contacts.push(value);
    else if (field === "expires") expires = value;
    else if (field === "policy") policy = value;
    else if (field === "encryption") encryption = value;
    else if (field === "canonical") canonical.push(value);
    else if (field === "preferred-languages") preferredLanguages = value;
  }

  const expiresMs = expires ? Date.parse(expires) : NaN;
  const expired = Number.isFinite(expiresMs) ? expiresMs < nowMs : null;
  const valid = contacts.length > 0 && Boolean(expires) && expired === false;

  return {
    found: contacts.length > 0 || Boolean(expires),
    valid,
    expired,
    contacts: contacts.slice(0, 5),
    expires,
    policy,
    encryption,
    preferredLanguages,
    canonical: canonical.slice(0, 3),
  };
}

/**
 * Fetch https://<domain>/.well-known/security.txt (capped to 64 KB, redirects not blindly followed).
 */
export async function fetchSecurityTxt(
  domain,
  { fetchImpl = globalThis.fetch, timeoutMs = 6000, nowMs = Date.now() } = {},
) {
  const url = `https://${domain}/.well-known/security.txt`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchImpl(url, {
      method: "GET",
      redirect: "manual",
      headers: {
        Accept: "text/plain",
        "User-Agent": "apify-mcp-dns-ssl-domain-intel/1.0 (+https://apify.com)",
      },
      signal: controller.signal,
    });

    const headersObj = {};
    if (res.headers && typeof res.headers.forEach === "function") {
      res.headers.forEach((v, k) => {
        headersObj[k] = v;
      });
    }

    if (!res.ok) {
      return { found: false, valid: false, statusCode: res.status, headers: headersObj };
    }

    const contentType = String(headersObj["content-type"] || "");
    if (contentType && /text\/html/i.test(contentType)) {
      return { found: false, valid: false, statusCode: res.status, headers: headersObj };
    }

    const rawText = await res.text();
    const capped = rawText.length > SECURITY_TXT_MAX_BYTES ? rawText.slice(0, SECURITY_TXT_MAX_BYTES) : rawText;
    const parsed = parseSecurityTxt(capped, nowMs);
    return { ...parsed, statusCode: res.status, headers: headersObj };
  } catch {
    return { found: false, valid: false, statusCode: null, headers: {} };
  } finally {
    clearTimeout(timer);
  }
}
