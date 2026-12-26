/**
 * RFC 7208 (SPF), RFC 7489 (DMARC), MTA-STS, BIMI, and CAA email/CA security scoring engine.
 */

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function analyzeSpf(txtRecords) {
  const spfRecords = (txtRecords || []).filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
  if (spfRecords.length === 0) {
    return {
      present: false,
      recordCount: 0,
      record: null,
      allQualifier: null,
      dnsLookupCount: 0,
      exceedsLookupLimit: false,
      hasDeprecatedPtr: false,
      duplicateError: false,
    };
  }

  const record = spfRecords[0].trim();
  const tokens = record.split(/\s+/).slice(1);
  let allQualifier = null;
  let dnsLookupCount = 0;
  let hasDeprecatedPtr = false;

  for (const tok of tokens) {
    const clean = tok.toLowerCase();
    const allMatch = clean.match(/^([+\-~?])?all$/);
    if (allMatch) {
      allQualifier = allMatch[1] || "+";
      continue;
    }
    const bare = clean.replace(/^[+\-~?]/, "");
    if (
      bare.startsWith("include:") ||
      bare.startsWith("exists:") ||
      bare.startsWith("redirect=") ||
      bare === "a" ||
      bare.startsWith("a:") ||
      bare.startsWith("a/") ||
      bare === "mx" ||
      bare.startsWith("mx:") ||
      bare.startsWith("mx/") ||
      bare === "ptr" ||
      bare.startsWith("ptr:")
    ) {
      dnsLookupCount += 1;
      if (bare === "ptr" || bare.startsWith("ptr:")) hasDeprecatedPtr = true;
    }
  }

  return {
    present: true,
    recordCount: spfRecords.length,
    record: record.slice(0, 256),
    allQualifier,
    dnsLookupCount,
    exceedsLookupLimit: dnsLookupCount > 10,
    hasDeprecatedPtr,
    duplicateError: spfRecords.length > 1,
  };
}

export function analyzeDmarc(dmarcTxtRecords) {
  const records = (dmarcTxtRecords || []).filter((t) => /^v=DMARC1(?:\s*;|$)/i.test(t.trim()));
  if (records.length === 0) {
    return {
      present: false,
      recordCount: 0,
      record: null,
      policy: null,
      subdomainPolicy: null,
      pct: null,
      rua: [],
      ruf: [],
      adkim: null,
      aspf: null,
      duplicateError: false,
    };
  }

  const record = records[0].trim();
  const tags = {};
  for (const part of record.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const k = part.slice(0, eqIdx).trim().toLowerCase();
    const v = part.slice(eqIdx + 1).trim();
    tags[k] = v;
  }

  const pctNum = tags.pct !== undefined ? Number(tags.pct) : 100;
  return {
    present: true,
    recordCount: records.length,
    record: record.slice(0, 256),
    policy: tags.p ? tags.p.toLowerCase() : null,
    subdomainPolicy: tags.sp ? tags.sp.toLowerCase() : null,
    pct: Number.isFinite(pctNum) ? pctNum : null,
    rua: tags.rua ? tags.rua.split(",").map((s) => s.trim()).filter(Boolean) : [],
    ruf: tags.ruf ? tags.ruf.split(",").map((s) => s.trim()).filter(Boolean) : [],
    adkim: tags.adkim ? tags.adkim.toLowerCase() : "r",
    aspf: tags.aspf ? tags.aspf.toLowerCase() : "r",
    duplicateError: records.length > 1,
  };
}

/**
 * Evaluate full email & CA authorization posture (0-100).
 */
export function evaluateEmailSecurity(dnsData = {}, domain = "") {
  const spf = analyzeSpf(dnsData.txt);
  const dmarc = analyzeDmarc(dnsData.dmarcTxt);
  const mtaStsPresent = (dnsData.mtaStsTxt || []).some((t) => /^v=STSv1\b/i.test(t.trim()));
  const bimiPresent = (dnsData.bimiTxt || []).some((t) => /^v=BIMI1\b/i.test(t.trim()));
  const caaRecords = Array.isArray(dnsData.caa) ? dnsData.caa : [];
  const caaIssues = caaRecords.filter((r) => r.tag === "issue" || r.tag === "issuewild").map((r) => r.value);

  const issues = [];
  const recommendations = [];
  let score = 0;

  // SPF scoring (max 35 pts)
  if (!spf.present) {
    issues.push({ code: "SPF_MISSING", severity: "high", message: "No v=spf1 TXT record found." });
    recommendations.push(`Publish an SPF record (e.g. 'v=spf1 include:<provider> -all') for ${domain}.`);
  } else if (spf.duplicateError) {
    score += 5;
    issues.push({
      code: "SPF_DUPLICATE",
      severity: "high",
      message: `Found ${spf.recordCount} SPF records; RFC 7208 treats multiple SPF records as permerror.`,
    });
    recommendations.push("Merge all v=spf1 TXT records into a single record.");
  } else {
    if (spf.allQualifier === "-") score += 35;
    else if (spf.allQualifier === "~") score += 28;
    else if (spf.allQualifier === "?") {
      score += 12;
      issues.push({ code: "SPF_NEUTRAL_ALL", severity: "medium", message: "SPF ends with '?all' (neutral), offering weak spoofing protection." });
      recommendations.push("Tighten SPF qualifier from '?all' to '~all' or '-all'.");
    } else if (spf.allQualifier === "+") {
      issues.push({ code: "SPF_PASS_ALL", severity: "critical", message: "SPF ends with '+all', authorizing any host on the internet to spoof this domain." });
      recommendations.push("Replace '+all' with '-all' immediately.");
    } else {
      score += 15;
      issues.push({ code: "SPF_NO_ALL", severity: "medium", message: "SPF lacks an explicit terminating 'all' mechanism." });
    }

    if (spf.exceedsLookupLimit) {
      score -= 15;
      issues.push({
        code: "SPF_LOOKUP_LIMIT_EXCEEDED",
        severity: "high",
        message: `SPF requires ${spf.dnsLookupCount} DNS lookups (> RFC 7208 limit of 10), causing permerror.`,
      });
      recommendations.push("Flatten or consolidate SPF includes to <= 10 DNS lookups.");
    } else if (spf.dnsLookupCount >= 8) {
      issues.push({
        code: "SPF_LOOKUP_LIMIT_NEAR",
        severity: "low",
        message: `SPF uses ${spf.dnsLookupCount}/10 allowed DNS lookups.`,
      });
    }

    if (spf.hasDeprecatedPtr) {
      score -= 5;
      issues.push({ code: "SPF_DEPRECATED_PTR", severity: "low", message: "SPF uses deprecated 'ptr' mechanism (RFC 7208)." });
    }
  }

  // DMARC scoring (max 45 pts)
  if (!dmarc.present) {
    issues.push({ code: "DMARC_MISSING", severity: "high", message: `No _dmarc.${domain} TXT record found.` });
    recommendations.push(`Publish '_dmarc.${domain}' starting with 'v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}'.`);
  } else if (dmarc.duplicateError) {
    score += 5;
    issues.push({
      code: "DMARC_DUPLICATE",
      severity: "high",
      message: `Found ${dmarc.recordCount} DMARC records; receivers treat duplicates as invalid.`,
    });
  } else {
    if (dmarc.policy === "reject") score += 35;
    else if (dmarc.policy === "quarantine") score += 26;
    else if (dmarc.policy === "none") {
      score += 10;
      issues.push({
        code: "DMARC_POLICY_NONE",
        severity: "medium",
        message: "DMARC is in monitor-only mode (p=none); spoofed mail is still delivered.",
      });
      recommendations.push("Advance DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject'.");
    } else {
      issues.push({ code: "DMARC_INVALID_POLICY", severity: "high", message: `Unrecognized DMARC policy: '${dmarc.policy}'.` });
    }

    if (dmarc.pct !== null && dmarc.pct < 100 && (dmarc.policy === "reject" || dmarc.policy === "quarantine")) {
      score -= 6;
      issues.push({ code: "DMARC_PARTIAL_PCT", severity: "low", message: `DMARC enforces only pct=${dmarc.pct}% of messages.` });
    }

    if (dmarc.rua.length > 0) score += 10;
    else {
      issues.push({ code: "DMARC_NO_RUA", severity: "low", message: "DMARC record lacks an aggregate report URI (rua=)." });
    }
  }

  // MTA-STS, BIMI & CAA bonus/hardening (max 20 pts)
  if (mtaStsPresent) score += 8;
  if (bimiPresent) score += 4;
  if (caaRecords.length > 0) score += 8;
  else {
    issues.push({ code: "CAA_MISSING", severity: "low", message: "No CAA DNS records restrict which Certificate Authorities can issue TLS certs." });
    recommendations.push(`Add CAA records (e.g. \`0 issue "letsencrypt.org"\`) to constrain certificate issuance.`);
  }

  score = Math.max(0, Math.min(100, score));
  return {
    score,
    grade: gradeFromScore(score),
    spf,
    dmarc,
    mtaSts: { present: mtaStsPresent },
    bimi: { present: bimiPresent },
    caa: { present: caaRecords.length > 0, records: caaRecords, allowedCas: Array.from(new Set(caaIssues)) },
    issues,
    recommendations,
  };
}
