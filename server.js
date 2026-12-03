/*
 * nova-api — the cloud half of Nova OS.
 *
 * Two jobs:
 *   1. /api/inspect  — reverse-engineer a live page: identity, stack, security, endpoints.
 *   2. /api/proxy    — serve a page through this server so the Nova Browser can show sites
 *                      that refuse to be embedded (X-Frame-Options / CSP frame-ancestors).
 *
 * No dependencies. Node 18+ (global fetch). Free-tier friendly: small memory, no disk writes.
 */
"use strict";

const http = require("http");
const { URL } = require("url");

const PORT = process.env.PORT || 10000;
const VERSION = "1.0.0";
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 NovaOS/1.0";
const MAX_BYTES = 6 * 1024 * 1024;
const TIMEOUT_MS = 15000;

/* ---------------------------------------------------------------- helpers */

const json = (res, code, body, extra = {}) => {
  const s = JSON.stringify(body);
  res.writeHead(code, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(s),
    "access-control-allow-origin": "*",
    "access-control-allow-headers": "*",
    "cache-control": "no-store",
    ...extra,
  });
  res.end(s);
};

const fail = (res, code, message, detail) =>
  json(res, code, { ok: false, error: message, detail: detail || null });

/** Reject anything that is not a public http(s) target. */
function checkTarget(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    return { error: "That is not a valid URL." };
  }
  if (u.protocol !== "http:" && u.protocol !== "https:")
    return { error: "Only http and https URLs can be inspected." };
  const host = u.hostname.toLowerCase();
  const blocked =
    host === "localhost" ||
    host === "0.0.0.0" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    host === "[::1]";
  if (blocked) return { error: "Private and loopback addresses are not allowed." };
  return { url: u };
}

async function readLimited(response) {
  const reader = response.body?.getReader?.();
  if (!reader) return Buffer.from(await response.arrayBuffer());
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_BYTES) {
      try {
        await reader.cancel();
      } catch {}
      break;
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

/* ------------------------------------------------------------- fingerprints */

const TECH_RULES = [
  { name: "Next.js", test: ({ html, headers, scripts }) => /\/_next\//.test(html) || headers["x-nextjs-cache"] || headers["x-vercel-id"], tag: "framework" },
  { name: "React", test: ({ html, scripts }) => /data-reactroot|__REACT_DEVTOOLS|react(-dom)?[.@/-]/.test(html) || scripts.some((s) => /react/.test(s)), tag: "framework" },
  { name: "Vue", test: ({ html }) => /__VUE__|data-v-[0-9a-f]{8}|vue(\.runtime)?[.@/-]/.test(html), tag: "framework" },
  { name: "Angular", test: ({ html }) => /ng-version=|ng-app|angular[.@/-]/.test(html), tag: "framework" },
  { name: "Svelte", test: ({ html }) => /svelte-|__sveltekit/.test(html), tag: "framework" },
  { name: "Astro", test: ({ html, headers }) => /astro-island|data-astro/.test(html) || headers["x-astro"], tag: "framework" },
  { name: "Nuxt", test: ({ html }) => /__NUXT__|\/_nuxt\//.test(html), tag: "framework" },
  { name: "WordPress", test: ({ html, headers }) => /wp-content|wp-includes/.test(html) || /wordpress/i.test(headers["x-powered-by"] || ""), tag: "cms" },
  { name: "Shopify", test: ({ html, headers, cookies }) => /cdn\.shopify\.com|shopify-section/.test(html) || headers["x-shopid"] || cookies.some((c) => /^_shopify/.test(c.name)), tag: "commerce" },
  { name: "Wix", test: ({ html }) => /static\.wixstatic\.com|wix-code/.test(html), tag: "site-builder" },
  { name: "Squarespace", test: ({ html }) => /static1\.squarespace\.com|squarespace-cdn/.test(html), tag: "site-builder" },
  { name: "Webflow", test: ({ html }) => /webflow\.(css|js)|data-wf-page/.test(html), tag: "site-builder" },
  { name: "Ghost", test: ({ html }) => /ghost-sdk|content="Ghost/.test(html), tag: "cms" },
  { name: "Drupal", test: ({ html, headers }) => /sites\/default\/files|drupal/i.test(html) || /drupal/i.test(headers["x-generator"] || ""), tag: "cms" },
  { name: "Joomla", test: ({ html }) => /content="Joomla!?/.test(html), tag: "cms" },
  { name: "Hugo", test: ({ html }) => /content="Hugo /.test(html), tag: "generator" },
  { name: "Jekyll", test: ({ html }) => /content="Jekyll /.test(html), tag: "generator" },
  { name: "Gatsby", test: ({ html }) => /___gatsby|gatsby-focus-wrapper/.test(html), tag: "framework" },
  { name: "Tailwind CSS", test: ({ html }) => /class="[^"]*\b(flex|grid|px-\d|text-(xs|sm|lg|xl))\b/.test(html) && /tailwind/.test(html), tag: "styling" },
  { name: "Bootstrap", test: ({ html, styles }) => /bootstrap(\.min)?\.css/.test(html) || styles.some((s) => /bootstrap/.test(s)), tag: "styling" },
  { name: "jQuery", test: ({ scripts, html }) => scripts.some((s) => /jquery/i.test(s)) || /jquery[.\-]\d/.test(html), tag: "library" },
  { name: "Google Analytics", test: ({ html, scripts }) => /googletagmanager\.com|gtag\(/.test(html) || scripts.some((s) => /googletagmanager|google-analytics/.test(s)), tag: "analytics" },
  { name: "Cloudflare", test: ({ headers, cookies }) => headers["cf-ray"] || headers["server"] === "cloudflare" || cookies.some((c) => c.name === "__cf_bm"), tag: "edge" },
  { name: "Vercel", test: ({ headers }) => headers["x-vercel-id"] || headers["server"] === "Vercel", tag: "hosting" },
  { name: "Netlify", test: ({ headers }) => headers["x-nf-request-id"] || /netlify/i.test(headers["server"] || ""), tag: "hosting" },
  { name: "Fastly", test: ({ headers }) => headers["x-served-by"] || headers["x-fastly-request-id"], tag: "edge" },
  { name: "Akamai", test: ({ headers }) => /akamai/i.test(headers["server"] || "") || headers["x-akamai-transformed"], tag: "edge" },
  { name: "Amazon CloudFront", test: ({ headers }) => headers["x-amz-cf-id"] || headers["via"], tag: "edge" },
  { name: "Nginx", test: ({ headers }) => /nginx/i.test(headers["server"] || ""), tag: "server" },
  { name: "Apache", test: ({ headers }) => /apache/i.test(headers["server"] || ""), tag: "server" },
  { name: "IIS", test: ({ headers }) => /iis|microsoft-httpapi/i.test(headers["server"] || ""), tag: "server" },
  { name: "Supabase", test: ({ html }) => /supabase\.co|sb_publishable_/.test(html), tag: "backend" },
  { name: "Firebase", test: ({ html }) => /firebaseio\.com|firebaseapp\.com/.test(html), tag: "backend" },
  { name: "Stripe", test: ({ html, scripts }) => /js\.stripe\.com/.test(html) || scripts.some((s) => /stripe/.test(s)), tag: "payments" },
  { name: "Sentry", test: ({ html }) => /sentry\.io|Sentry\.init/.test(html), tag: "observability" },
];

const SECURITY_HEADERS = [
  ["strict-transport-security", "HSTS", "Forces HTTPS for future visits"],
  ["content-security-policy", "CSP", "Restricts which scripts and frames may run"],
  ["x-content-type-options", "X-Content-Type-Options", "Stops MIME sniffing"],
  ["x-frame-options", "X-Frame-Options", "Blocks framing by other sites"],
  ["referrer-policy", "Referrer-Policy", "Limits referrer leakage"],
  ["permissions-policy", "Permissions-Policy", "Restricts powerful browser features"],
  ["cross-origin-opener-policy", "COOP", "Isolates the browsing context"],
  ["cross-origin-resource-policy", "CORP", "Restricts cross-origin reads"],
];

const META_RE = (name, html) => {
  const m = html.match(new RegExp(`<meta[^>]+(?:name|property)=["']${name}["'][^>]*content=["']([^"']*)["']`, "i"));
  return m ? m[1] : null;
};

const abs = (href, base) => {
  try {
    return new URL(href, base).href;
  } catch {
    return href;
  }
};

/* --------------------------------------------------------------- inspection */

async function inspect(target) {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let res;
  try {
    res = await fetch(target.href, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "user-agent": UA, accept: "text/html,application/xhtml+xml,*/*;q=0.8", "accept-language": "en-US,en;q=0.9" },
    });
    const buf = await readLimited(res);
    const ttfb = Date.now() - started;
    const contentType = res.headers.get("content-type") || "";
    const headers = {};
    res.headers.forEach((v, k) => (headers[k] = v));
    const cookies = (res.headers.getSetCookie?.() || []).map((raw) => {
      const [pair] = raw.split(";");
      const [name] = pair.split("=");
      return {
        name: name.trim(),
        secure: /;\s*secure/i.test(raw),
        httpOnly: /;\s*httponly/i.test(raw),
        sameSite: (raw.match(/;\s*samesite=([^;]+)/i) || [])[1] || null,
      };
    });
    const html = /text\/html|application\/xhtml/i.test(contentType) ? buf.toString("utf8") : "";
    const base = res.url || target.href;

    const scripts = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => abs(m[1], base));
    const styles = [...html.matchAll(/<link[^>]+rel=["']stylesheet["'][^>]*href=["']([^"']+)["']/gi)].map((m) => abs(m[1], base));
    const images = [...html.matchAll(/<img[^>]+src=["']([^"']+)["']/gi)].map((m) => abs(m[1], base));
    const links = [...html.matchAll(/<a[^>]+href=["']([^"'#][^"']*)["']/gi)].map((m) => abs(m[1], base));
    const forms = [...html.matchAll(/<form[^>]*>/gi)].map((m) => ({
      action: abs((m[0].match(/action=["']([^"']*)["']/i) || [])[1] || base, base),
      method: ((m[0].match(/method=["']([^"']*)["']/i) || [])[1] || "get").toUpperCase(),
      inputs: (m[0].match(/type=["']([^"']*)["']/gi) || []).length,
    }));
    const inline = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]).join("\n");
    const endpointPool = `${inline}\n${scripts.join("\n")}`;
    const endpoints = [...new Set([...endpointPool.matchAll(/(["'`])((?:\/|https?:\/\/)[\w\-./?=&%#{}:]*?(?:api|v\d|graphql|rest|auth|login|search|upload|webhook)[\w\-./?=&%#{}:]*)\1/gi)].map((m) => m[2]))].slice(0, 40);

    const page = {
      title: (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1]?.trim() || null,
      description: META_RE("description", html),
      lang: (html.match(/<html[^>]+lang=["']([^"']+)["']/i) || [])[1] || null,
      canonical: (html.match(/<link[^>]+rel=["']canonical["'][^>]*href=["']([^"']+)["']/i) || [])[1] || null,
      ogImage: META_RE("og:image", html),
      favicon: abs((html.match(/<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*href=["']([^"']+)["']/i) || [])[1] || "/favicon.ico", base),
    };

    const ctx = { html, headers, scripts, styles, cookies };
    const tech = TECH_RULES.filter((r) => {
      try {
        return r.test(ctx);
      } catch {
        return false;
      }
    }).map((r) => ({ name: r.name, tag: r.tag }));

    const present = [];
    const missing = [];
    for (const [key, label, why] of SECURITY_HEADERS) {
      if (headers[key]) present.push({ header: label, value: String(headers[key]).slice(0, 160), why });
      else missing.push({ header: label, why });
    }
    const security = {
      grade:
        missing.length === 0 ? "A" : missing.length <= 2 ? "B" : missing.length <= 4 ? "C" : missing.length <= 6 ? "D" : "F",
      score: Math.round((present.length / SECURITY_HEADERS.length) * 100),
      present,
      missing,
      mixedContent: /^https:/.test(base) && /(src|href)=["']http:\/\//i.test(html),
    };

    return {
      ok: true,
      url: target.href,
      finalUrl: base,
      status: res.status,
      contentType,
      timing: { ttfbMs: ttfb, totalMs: Date.now() - started },
      bytes: buf.length,
      page,
      server: {
        headers,
        server: headers.server || null,
        poweredBy: headers["x-powered-by"] || null,
        cookies,
      },
      tech,
      security,
      assets: {
        scripts: scripts.slice(0, 60),
        styles: styles.slice(0, 40),
        counts: {
          scripts: scripts.length,
          styles: styles.length,
          images: images.length,
          links: links.length,
          forms: forms.length,
          iframes: (html.match(/<iframe/gi) || []).length,
        },
      },
      endpoints,
      forms: forms.slice(0, 10),
      pwa: {
        manifest: abs((html.match(/<link[^>]+rel=["']manifest["'][^>]*href=["']([^"']+)["']/i) || [])[1] || "", base) || null,
        serviceWorker: /serviceWorker\.register/.test(inline),
      },
      notes: [
        "Static analysis only: nothing is executed and no files are uploaded.",
        "Tech detection is fingerprint-based, so it reports likely stacks, not proof.",
      ],
    };
  } catch (e) {
    return { ok: false, error: e.name === "AbortError" ? "The site took too long to respond." : e.message };
  } finally {
    clearTimeout(timer);
  }
}

/* -------------------------------------------------------------------- proxy */

async function proxy(target, res) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const upstream = await fetch(target.href, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "user-agent": UA, accept: "text/html,application/xhtml+xml,*/*;q=0.8", "accept-language": "en-US,en;q=0.9" },
    });
    const type = upstream.headers.get("content-type") || "application/octet-stream";
    if (!/text\/html|application\/xhtml/i.test(type)) {
      const buf = await readLimited(upstream);
      res.writeHead(upstream.status, {
        "content-type": type,
        "content-length": buf.length,
        "access-control-allow-origin": "*",
        "cache-control": "public, max-age=60",
      });
      return res.end(buf);
    }
    let html = (await readLimited(upstream)).toString("utf8");
    const base = upstream.url || target.href;

    // The frame is ours now: drop policies that would refuse it, and give relative URLs a base.
    html = html
      .replace(/<meta[^>]+http-equiv=["']content-security-policy["'][^>]*>/gi, "")
      .replace(/<base[^>]*>/gi, "");
    // Keep navigation inside the proxy: a plain link would jump to the real origin
    // and hit its frame-blocking headers again.
    const guard = `<script>(function(){
      var P=location.origin+'/api/proxy?url=';
      function abs(h){try{return new URL(h,document.baseURI).href}catch(e){return null}}
      document.addEventListener('click',function(e){
        var a=e.target&&e.target.closest?e.target.closest('a[href]'):null;
        if(!a)return;
        var h=a.getAttribute('href');
        if(!h||h.charAt(0)==='#'||/^(javascript|mailto|tel|data):/i.test(h))return;
        if(a.target==='_blank')return;
        var u=abs(h);
        if(!u||!/^https?:/i.test(u))return;
        e.preventDefault();
        location.href=P+encodeURIComponent(u);
      },true);
      document.addEventListener('submit',function(e){
        e.preventDefault();
        try{parent.postMessage({type:'nova-proxy-notice',text:'Forms do not work through the proxy.'},'*')}catch(_){}
      },true);
    })();</script>`;
    const inject = `<base href="${base}"><meta name="nova-proxy" content="1">${guard}`;
    html = /<head[^>]*>/i.test(html) ? html.replace(/<head([^>]*)>/i, `<head$1>${inject}`) : inject + html;

    res.writeHead(upstream.status, {
      "content-type": "text/html; charset=utf-8",
      "content-length": Buffer.byteLength(html),
      "access-control-allow-origin": "*",
      "cache-control": "public, max-age=60",
      "x-nova-proxy": "1",
    });
    res.end(html);
  } catch (e) {
    res.writeHead(502, { "content-type": "text/html; charset=utf-8", "access-control-allow-origin": "*" });
    res.end(
      `<body style="font:15px system-ui;padding:40px;background:#0b1020;color:#e6e9f2"><h2>Nova server could not load that page</h2><p>${String(
        e.message
      ).replace(/[<>&]/g, "")}</p></body>`
    );
  } finally {
    clearTimeout(timer);
  }
}

/* -------------------------------------------------------------------- serve */

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET,OPTIONS",
      "access-control-allow-headers": "*",
    });
    return res.end();
  }

  if (u.pathname === "/" || u.pathname === "/health") {
    return json(res, 200, {
      ok: true,
      service: "nova-api",
      version: VERSION,
      uptimeSec: Math.round(process.uptime()),
      endpoints: ["/api/inspect?url=", "/api/proxy?url=", "/api/headers?url="],
    });
  }

  const raw = u.searchParams.get("url");
  if (u.pathname.startsWith("/api/")) {
    if (!raw) return fail(res, 400, "Add ?url=https://example.com");
    const checked = checkTarget(raw);
    if (checked.error) return fail(res, 400, checked.error);

    if (u.pathname === "/api/inspect") {
      const out = await inspect(checked.url);
      return json(res, out.ok ? 200 : 502, out);
    }
    if (u.pathname === "/api/headers") {
      const out = await inspect(checked.url);
      if (!out.ok) return json(res, 502, out);
      return json(res, 200, { ok: true, url: out.finalUrl, status: out.status, headers: out.server.headers });
    }
    if (u.pathname === "/api/proxy") return proxy(checked.url, res);
    return fail(res, 404, "Unknown endpoint.");
  }

  return json(res, 404, { ok: false, error: "Not found" });
});

server.listen(PORT, () => console.log(`nova-api ${VERSION} listening on ${PORT}`));
