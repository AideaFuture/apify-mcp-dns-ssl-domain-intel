/**
 * Composite domain intelligence auditor combining domain-guard, DoH DNS,
 * provider fingerprinting, RFC 7208/7489 email security, TLS, and security.txt.
 */

import { normalizeDomain, partitionResolvedIps } from "./domain-guard.mjs";
import { resolveDomainDns } from "./doh-client.mjs";
import { fingerprintProviders } from "./provider-fingerprinter.mjs";
import { evaluateEmailSecurity } from "./email-security.mjs";
import { fetchSecurityTxt, inspectTlsCertificate } from "./tls-and-securitytxt.mjs";

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function buildMarkdownSummary(record) {
  const emailProv = record.providers?.email?.join("/") || "none";
  const dnsProv = record.providers?.dns?.join("/") || "unknown";
  const tlsPart = record.tls?.reachable
    ? `${record.tls.protocol || "TLS"} (${record.tls.daysUntilExpiry ?? "?"}d, valid=${record.tls.valid})`
    : "unreachable";
  const issueTags = record.issues.length > 0 ? record.issues.map((i) => i.code).slice(0, 6).join(", ") : "none";
  return (
    `**${record.domain}** | Score: **${record.domainHealthScore}/100 (${record.grade})** | ` +
    `Email: **${record.emailSecurityScore}/100 (${record.emailGrade})** | Risk: **${record.riskLevel}** | ` +
    `DNS: ${dnsProv} | Mail: ${emailProv} | TLS: ${tlsPart} | Issues: ${issueTags}`
  );
}

/**
 * Audit a single domain or URL into a compact (<2.5 KB) intelligence digest.
 */
export async function auditDomain(rawInput, options = {}) {
  const normalized = normalizeDomain(rawInput);
  if (!normalized.ok) {
    return {
      input: rawInput,
      domain: null,
      status: "blocked",
      errorCode: normalized.errorCode,
      errorMessage: normalized.errorMessage,
    };
  }

  const domain = normalized.domain;
  const checkTls = options.checkTls !== false;
  const checkSecurityTxt = options.checkSecurityTxt !== false;
  const timeoutMs = Math.max(1000, Math.min(20_000, Number(options.timeoutMs) || 6000));
  const includeMarkdownSummary = options.includeMarkdownSummary !== false;
  const nowMs = options.nowMs ?? Date.now();

  const resolveDnsFn = options.resolveDomainDns || resolveDomainDns;
  const inspectTlsFn = options.inspectTlsCertificate || inspectTlsCertificate;
  const fetchSecTxtFn = options.fetchSecurityTxt || fetchSecurityTxt;

  const dnsData = await resolveDnsFn(domain, {
    fetchImpl: options.fetchImpl,
    timeoutMs,
  });

  const { publicIps: publicA, blockedIps: blockedA } = partitionResolvedIps(dnsData.a);
  const { publicIps: publicAAAA, blockedIps: blockedAAAA } = partitionResolvedIps(dnsData.aaaa);
  const targetIp = publicA[0] || publicAAAA[0] || null;

  const issues = [];
  const recommendations = [];

  if (blockedA.length > 0 || blockedAAAA.length > 0) {
    issues.push({
      code: "PRIVATE_DNS_ANSWER_BLOCKED",
      severity: "high",
      message: `Domain resolved to private/reserved IP(s) (${[...blockedA, ...blockedAAAA].join(", ")}); outbound probes skipped.`,
    });
  }

  let tlsInfo = { reachable: false, valid: null, skipped: !checkTls || !targetIp };
  if (checkTls && targetIp) {
    try {
      tlsInfo = await inspectTlsFn(domain, targetIp, { timeoutMs, nowMs });
    } catch (err) {
      tlsInfo = {
        reachable: false,
        valid: false,
        errorCode: err?.code || "TLS_ERROR",
        errorMessage: err?.message || String(err),
      };
    }
  }

  let secTxt = { found: false, valid: false, skipped: !checkSecurityTxt || !targetIp };
  let responseHeaders = {};
  if (checkSecurityTxt && targetIp) {
    const rawSec = await fetchSecTxtFn(domain, {
      fetchImpl: options.securityTxtFetchImpl || options.fetchImpl,
      timeoutMs,
      nowMs,
    });
    responseHeaders = rawSec.headers || {};
    const { headers: _omit, ...rest } = rawSec;
    secTxt = rest;
  }

  const emailSecurity = evaluateEmailSecurity(dnsData, domain);
  issues.push(...emailSecurity.issues);
  recommendations.push(...emailSecurity.recommendations);

  // TLS grading adjustments (contributes up to 50% weight alongside email posture).
  let tlsPenalty = 0;
  let minRisk = "low";
  const elevateRisk = (level) => {
    const order = { low: 0, medium: 1, high: 2, critical: 3 };
    if (order[level] > order[minRisk]) minRisk = level;
  };

  if (emailSecurity.issues.some((i) => i.severity === "critical")) elevateRisk("critical");
  else if (emailSecurity.issues.some((i) => i.severity === "high")) elevateRisk("high");
  else if (emailSecurity.issues.some((i) => i.severity === "medium")) elevateRisk("medium");

  if (checkTls && targetIp) {
    if (!tlsInfo.reachable) {
      tlsPenalty += 30;
      elevateRisk("high");
      issues.push({ code: "TLS_UNREACHABLE", severity: "high", message: "HTTPS port 443 TLS handshake failed." });
    } else {
      if (tlsInfo.expired) {
        tlsPenalty += 50;
        elevateRisk("critical");
        issues.push({ code: "TLS_EXPIRED", severity: "critical", message: "TLS certificate has expired." });
        recommendations.push("Renew the TLS certificate immediately.");
      } else if (tlsInfo.daysUntilExpiry !== null && tlsInfo.daysUntilExpiry < 14) {
        tlsPenalty += 25;
        elevateRisk("high");
        issues.push({
          code: "TLS_EXPIRING_CRITICAL",
          severity: "high",
          message: `TLS certificate expires in ${tlsInfo.daysUntilExpiry} day(s).`,
        });
        recommendations.push("Renew TLS certificate urgently (<14 days remaining).");
      } else if (tlsInfo.daysUntilExpiry !== null && tlsInfo.daysUntilExpiry < 30) {
        tlsPenalty += 10;
        elevateRisk("medium");
        issues.push({
          code: "TLS_EXPIRING_SOON",
          severity: "medium",
          message: `TLS certificate expires in ${tlsInfo.daysUntilExpiry} day(s).`,
        });
      }

      if (!tlsInfo.hostnameMatch) {
        tlsPenalty += 40;
        elevateRisk("critical");
        issues.push({ code: "TLS_HOSTNAME_MISMATCH", severity: "critical", message: "Certificate CN/SAN does not match domain." });
      }
      if (!tlsInfo.authorized && !tlsInfo.expired) {
        tlsPenalty += 30;
        elevateRisk("high");
        issues.push({
          code: "TLS_UNTRUSTED_CHAIN",
          severity: "high",
          message: `Certificate chain not trusted (${tlsInfo.authorizationError || "unknown"}).`,
        });
      }
      if (tlsInfo.protocol === "TLSv1" || tlsInfo.protocol === "TLSv1.1") {
        tlsPenalty += 25;
        elevateRisk("high");
        issues.push({
          code: "TLS_DEPRECATED_PROTOCOL",
          severity: "high",
          message: `Deprecated protocol negotiated: ${tlsInfo.protocol}.`,
        });
        recommendations.push("Disable TLSv1.0/TLSv1.1 and enforce TLSv1.2+ (prefer TLSv1.3).");
      }
    }
  }

  if (checkSecurityTxt && secTxt.found && secTxt.expired === true) {
    issues.push({
      code: "SECURITY_TXT_EXPIRED",
      severity: "low",
      message: `RFC 9116 security.txt expired on ${secTxt.expires}.`,
    });
    recommendations.push("Update the Expires timestamp in /.well-known/security.txt.");
  }

  const providers = fingerprintProviders(dnsData, responseHeaders, tlsInfo.issuer);

  // Composite score: 50% email security + 50% TLS/hygiene baseline (small +5 if valid security.txt).
  let baseTlsScore = 100 - tlsPenalty;
  if (checkSecurityTxt && secTxt.found && secTxt.expired) baseTlsScore -= 5;
  baseTlsScore = Math.max(0, Math.min(100, baseTlsScore));

  const domainHealthScore = Math.max(
    0,
    Math.min(100, Math.round(emailSecurity.score * 0.5 + baseTlsScore * 0.5)),
  );
  const grade = gradeFromScore(domainHealthScore);
  if (domainHealthScore < 40) elevateRisk("critical");
  else if (domainHealthScore < 60) elevateRisk("high");
  else if (domainHealthScore < 80) elevateRisk("medium");

  const record = {
    domain,
    status: "ok",
    domainHealthScore,
    grade,
    riskLevel: minRisk,
    emailSecurityScore: emailSecurity.score,
    emailGrade: emailSecurity.grade,
    providers,
    dns: {
      resolver: dnsData.resolver,
      dnssecValidated: dnsData.dnssecValidated,
      a: publicA.slice(0, 6),
      aaaa: publicAAAA.slice(0, 4),
      mx: dnsData.mx.slice(0, 6),
      ns: dnsData.ns.slice(0, 6),
      caa: dnsData.caa.slice(0, 6),
      txtCount: dnsData.txt.length,
    },
    emailSecurity: {
      spf: emailSecurity.spf,
      dmarc: emailSecurity.dmarc,
      mtaSts: emailSecurity.mtaSts,
      bimi: emailSecurity.bimi,
      caa: emailSecurity.caa,
    },
    tls: tlsInfo,
    securityTxt: secTxt,
    issues,
    recommendations,
  };
  if (includeMarkdownSummary) record.tokenOptimizedMarkdown = buildMarkdownSummary(record);
  return record;
}
