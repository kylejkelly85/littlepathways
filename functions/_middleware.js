// RFC 8288 web links advertising machine-readable agent-discovery resources
// (RFC 9727, RFC 8631). Served on the homepage via the Link response header
// and mirrored as <link> elements in the HTML head.
const AGENT_DISCOVERY_LINKS = [
  '</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json"',
  '</.well-known/mcp/server-card.json>; rel="service-desc"; type="application/mcp-server-card+json"',
  '</>; rel="service-doc"; type="text/html"',
  '</.well-known/agent-card.json>; rel="describedby"; type="application/json"',
];

export async function onRequest(context) {
  const { request, next } = context;
  const response = await next();

  const contentType = response.headers.get("Content-Type") || "";
  if (!contentType.includes("text/html")) {
    return response;
  }

  // Clone headers so we can safely add Vary: Accept to BOTH HTML and Markdown responses
  const headers = new Headers(response.headers);
  const existingVary = headers.get("Vary") || "";
  const varyTokens = existingVary
    .split(",")
    .map((token) => token.trim().toLowerCase())
    .filter(Boolean);
  if (!varyTokens.includes("accept")) {
    headers.set("Vary", existingVary ? `${existingVary}, Accept` : "Accept");
  }

  // Agent discovery per RFC 8288 / RFC 9727 on the homepage response
  const { pathname } = new URL(request.url);
  if (pathname === "/" || pathname === "/index.html") {
    mergeLinkHeaders(headers, AGENT_DISCOVERY_LINKS);
  }

  const accept = request.headers.get("Accept") || "";
  if (!accept.includes("text/markdown")) {
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }

  // Convert HTML body to clean Markdown
  const html = await response.text();
  const markdown = htmlToMarkdown(html);

  headers.set("Content-Type", "text/markdown; charset=utf-8");
  headers.delete("Content-Length");

  return new Response(markdown, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// Merge additional RFC 8288 links into the Link header without duplicating
// links that are already present (e.g. set by the static/_headers edge rules).
function mergeLinkHeaders(headers, links) {
  const existing = (headers.get("Link") || "")
    .split(/,(?=\s*<)/)
    .map((part) => part.trim())
    .filter(Boolean);

  const missing = links.filter((link) => {
    const target = linkTarget(link);
    const rels = linkRels(link);
    return !existing.some((part) => {
      if (linkTarget(part) !== target) {
        return false;
      }
      const existingRels = linkRels(part);
      return rels.some((rel) => existingRels.includes(rel));
    });
  });

  if (missing.length === 0) {
    return;
  }
  headers.set("Link", existing.concat(missing).join(", "));
}

function linkTarget(link) {
  const match = link.match(/<([^>]*)>/);
  return match ? match[1] : null;
}

function linkRels(link) {
  const match = link.match(/;\s*rel\s*=\s*(?:"([^"]*)"|([^;,\s]+))/i);
  const value = match ? (match[1] !== undefined ? match[1] : match[2]) : "";
  return value.toLowerCase().split(/\s+/).filter(Boolean);
}

function htmlToMarkdown(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<svg[\s\S]*?<\/svg>/gi, "")
    .replace(/<nav[\s\S]*?<\/nav>/gi, "")
    .replace(/<h1[^>]*>([\s\S]*?)<\/h1>/gi, "\n# $1\n\n")
    .replace(/<h2[^>]*>([\s\S]*?)<\/h2>/gi, "\n## $1\n\n")
    .replace(/<h3[^>]*>([\s\S]*?)<\/h3>/gi, "\n### $1\n\n")
    .replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, "- $1\n")
    .replace(/<a[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, "[$2]($1)")
    .replace(/<strong[^>]*>([\s\S]*?)<\/strong>/gi, "**$1**")
    .replace(/<b[^>]*>([\s\S]*?)<\/b>/gi, "**$1**")
    .replace(/<em[^>]*>([\s\S]*?)<\/em>/gi, "*$1*")
    .replace(/<p[^>]*>([\s\S]*?)<\/p>/gi, "$1\n\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]+>/g, "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim() + "\n";
}