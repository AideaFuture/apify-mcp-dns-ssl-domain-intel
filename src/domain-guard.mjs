/**
 * Strict domain normalization & SSRF IP/hostname guard.
 * Blocks localhost, private RFC1918/RFC4193/RFC6598 ranges, link-local metadata IPs,
 * IP literals, and malformed host labels.
 */

import net from "node:net";

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".localdomain",
  ".internal",
  ".home.arpa",
  ".invalid",
  ".test",
];

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function ipv4ToInt(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function inCidr4(ipInt, baseStr, prefixLen) {
  const base = ipv4ToInt(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

/**
 * Returns true if an IPv4 or IPv6 address belongs to a non-public / reserved range.
 */
export function isBlockedIp(rawIp) {
  const ip = String(rawIp ?? "").trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  const ver = net.isIP(ip);
  if (ver === 4) {
    const n = ipv4ToInt(ip);
    if (n === null) return true;
    return (
      inCidr4(n, "0.0.0.0", 8) ||
      inCidr4(n, "10.0.0.0", 8) ||
      inCidr4(n, "100.64.0.0", 10) ||
      inCidr4(n, "127.0.0.0", 8) ||
      inCidr4(n, "169.254.0.0", 16) ||
      inCidr4(n, "172.16.0.0", 12) ||
      inCidr4(n, "192.0.0.0", 24) ||
      inCidr4(n, "192.0.2.0", 24) ||
      inCidr4(n, "192.168.0.0", 16) ||
      inCidr4(n, "198.18.0.0", 15) ||
      inCidr4(n, "198.51.100.0", 24) ||
      inCidr4(n, "203.0.113.0", 24) ||
      inCidr4(n, "224.0.0.0", 4) ||
      inCidr4(n, "240.0.0.0", 4)
    );
  }
  if (ver === 6) {
    // Check IPv4-mapped IPv6 (`::ffff:127.0.0.1` or `::ffff:7f00:1`).
    const mappedDotted = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mappedDotted) return isBlockedIp(mappedDotted[1]);
    const mappedHex = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      return isBlockedIp(`${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`);
    }
    if (ip === "::" || ip === "::1") return true;
    // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8), docs (2001:db8::/32).
    const firstHextet = parseInt(ip.split(":")[0] || "0", 16);
    if ((firstHextet & 0xfe00) === 0xfc00) return true;
    if ((firstHextet & 0xffc0) === 0xfe80) return true;
    if ((firstHextet & 0xff00) === 0xff00) return true;
    if (ip.startsWith("2001:db8:") || ip.startsWith("2001:0db8:")) return true;
    return false;
  }
  return true;
}

/**
 * Normalize a bare domain or URL into a validated lowercase ASCII FQDN.
 * Returns { ok: true, domain } | { ok: false, errorCode, errorMessage }.
 */
export function normalizeDomain(rawInput) {
  const input = String(rawInput ?? "").trim();
  if (!input) {
    return { ok: false, errorCode: "EMPTY_DOMAIN", errorMessage: "Empty domain input" };
  }

  let candidate = input;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch {
      return { ok: false, errorCode: "INVALID_URL", errorMessage: `Malformed URL: ${input}` };
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return {
        ok: false,
        errorCode: "DISALLOWED_SCHEME",
        errorMessage: `Only http/https URLs or bare domains are accepted (got ${parsed.protocol})`,
      };
    }
    candidate = parsed.hostname;
  } else {
    // Strip path/query/fragment/userinfo/port if given without scheme.
    if (candidate.includes("@")) candidate = candidate.split("@").pop();
    candidate = candidate.split(/[/?#]/)[0];
    if (candidate.startsWith("[") && candidate.includes("]")) {
      candidate = candidate.slice(1, candidate.indexOf("]"));
    } else if ((candidate.match(/:/g) || []).length === 1) {
      candidate = candidate.split(":")[0];
    }
    // Punycode-normalize internationalized domains via URL().
    try {
      candidate = new URL(`https://${candidate}`).hostname;
    } catch {
      const stripped = candidate.replace(/\.+$/, "");
      const parts = stripped.split(".");
      if (parts.length >= 2 && /^\d+$/.test(parts[parts.length - 1])) {
        return {
          ok: false,
          errorCode: "INVALID_TLD",
          errorMessage: `Numeric top-level domain blocked: ${stripped}`,
        };
      }
      return { ok: false, errorCode: "INVALID_DOMAIN", errorMessage: `Malformed domain: ${input}` };
    }
  }

  const domain = candidate.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!domain) {
    return { ok: false, errorCode: "INVALID_DOMAIN", errorMessage: `Empty hostname from input: ${input}` };
  }

  if (net.isIP(domain) !== 0) {
    return {
      ok: false,
      errorCode: "IP_LITERAL_BLOCKED",
      errorMessage: `Raw IP literals are not allowed (${domain}); supply a public domain name.`,
    };
  }

  if (domain === "localhost" || BLOCKED_HOST_SUFFIXES.some((s) => domain.endsWith(s))) {
    return {
      ok: false,
      errorCode: "SSRF_HOST_BLOCKED",
      errorMessage: `Local or internal hostname blocked: ${domain}`,
    };
  }

  if (domain.length > 253) {
    return { ok: false, errorCode: "DOMAIN_TOO_LONG", errorMessage: `Domain exceeds 253 chars: ${domain}` };
  }

  const labels = domain.split(".");
  if (labels.length < 2) {
    return {
      ok: false,
      errorCode: "INVALID_FQDN",
      errorMessage: `Domain must contain at least two labels (got '${domain}').`,
    };
  }

  if (labels.some((lbl) => !LABEL_RE.test(lbl))) {
    return {
      ok: false,
      errorCode: "INVALID_LABEL",
      errorMessage: `Domain contains invalid RFC 1123 label: ${domain}`,
    };
  }

  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) {
    return {
      ok: false,
      errorCode: "INVALID_TLD",
      errorMessage: `Numeric top-level domain blocked: ${domain}`,
    };
  }

  return { ok: true, domain };
}

/**
 * Filter resolved A/AAAA IP list into { publicIps, blockedIps }.
 */
export function partitionResolvedIps(ips) {
  const publicIps = [];
  const blockedIps = [];
  for (const ip of ips || []) {
    if (isBlockedIp(ip)) blockedIps.push(ip);
    else publicIps.push(ip);
  }
  return { publicIps, blockedIps };
}
