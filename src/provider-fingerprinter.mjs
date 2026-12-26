/**
 * Conservative cloud, DNS, CDN, and email provider fingerprinting from NS, MX, SPF, and HTTP headers.
 */

const DNS_PATTERNS = [
  { name: "Cloudflare", re: /\.ns\.cloudflare\.com$/i },
  { name: "AWS Route 53", re: /\.awsdns-\d+\.(?:com|net|org|co\.uk)$/i },
  { name: "Google Cloud DNS", re: /\.googledomains\.com$|\.dns\.google$/i },
  { name: "Azure DNS", re: /\.azure-dns\.(?:com|net|org|info)$/i },
  { name: "Vercel DNS", re: /\.vercel-dns\.com$/i },
  { name: "Netlify DNS", re: /\.nsone\.net$/i },
  { name: "DigitalOcean DNS", re: /\.digitalocean\.com$/i },
  { name: "Namecheap", re: /\.registrar-servers\.com$/i },
  { name: "GoDaddy", re: /\.domaincontrol\.com$/i },
];

const EMAIL_MX_PATTERNS = [
  { name: "Google Workspace", re: /(?:^|\.)(?:aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)$/i },
  { name: "Microsoft 365", re: /\.mail\.protection\.outlook\.com$/i },
  { name: "Proton Mail", re: /\.protonmail\.ch$/i },
  { name: "Fastmail", re: /\.messagingengine\.com$/i },
  { name: "Zoho Mail", re: /\.zoho\.(?:com|eu|in)$/i },
  { name: "Mimecast", re: /\.mimecast\.com$/i },
  { name: "Proofpoint", re: /\.pphosted\.com$/i },
  { name: "Amazon SES", re: /\.amazonses\.com$/i },
  { name: "Mailgun", re: /\.mailgun\.org$/i },
  { name: "SendGrid", re: /\.sendgrid\.net$/i },
  { name: "Cloudflare Email Routing", re: /\.mx\.cloudflare\.net$/i },
];

const EMAIL_SPF_PATTERNS = [
  { name: "Google Workspace", re: /_spf\.google\.com/i },
  { name: "Microsoft 365", re: /spf\.protection\.outlook\.com/i },
  { name: "Amazon SES", re: /amazonses\.com/i },
  { name: "SendGrid", re: /sendgrid\.net/i },
  { name: "Mailgun", re: /mailgun\.org/i },
  { name: "Postmark", re: /spf\.mtasv\.net/i },
  { name: "Resend", re: /resend\.com/i },
  { name: "Mailchimp", re: /servers\.mcsv\.net/i },
  { name: "HubSpot", re: /hubspotemail\.net/i },
  { name: "Zendesk", re: /mail\.zendesk\.com/i },
];

function matchAll(values, patterns) {
  const found = new Set();
  for (const val of values || []) {
    for (const { name, re } of patterns) {
      if (re.test(val)) found.add(name);
    }
  }
  return Array.from(found);
}

/**
 * Identify DNS, email, and hosting/CDN providers from resolved DNS records & optional response headers.
 */
export function fingerprintProviders(dnsData = {}, responseHeaders = {}, tlsIssuer = "") {
  const dnsProviders = matchAll(dnsData.ns, DNS_PATTERNS);
  const mxHosts = (dnsData.mx || []).map((m) => m.exchange);
  const emailProviders = new Set(matchAll(mxHosts, EMAIL_MX_PATTERNS));

  const spfRecords = (dnsData.txt || []).filter((t) => /^v=spf1\b/i.test(t));
  for (const spf of spfRecords) {
    for (const { name, re } of EMAIL_SPF_PATTERNS) {
      if (re.test(spf)) emailProviders.add(name);
    }
  }

  const cdn = new Set();
  const h = {};
  for (const [k, v] of Object.entries(responseHeaders || {})) {
    h[k.toLowerCase()] = String(v).toLowerCase();
  }
  if (h["cf-ray"] || h.server?.includes("cloudflare")) cdn.add("Cloudflare");
  if (h["x-vercel-id"] || h.server?.includes("vercel")) cdn.add("Vercel");
  if (h["x-nf-request-id"] || h.server?.includes("netlify")) cdn.add("Netlify");
  if (h["x-amz-cf-id"] || h.via?.includes("cloudfront")) cdn.add("AWS CloudFront");
  if (h["x-served-by"]?.includes("cache-") || h["fastly-debug-digest"]) cdn.add("Fastly");
  if (h.server?.includes("github.com")) cdn.add("GitHub Pages");
  if (cdn.size === 0 && dnsProviders.includes("Cloudflare")) cdn.add("Cloudflare (NS hint)");

  const issuer = String(tlsIssuer || "");
  if (issuer && /let's encrypt/i.test(issuer)) {
    // Certificate issuer is reported in `tls.issuer`; keep `providers` focused on infra.
  }

  return {
    dns: dnsProviders,
    email: Array.from(emailProviders),
    hostingCdn: Array.from(cdn),
  };
}
