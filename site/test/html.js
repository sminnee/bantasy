// Reads the built site in _site/ for the site checks. Run a build first:
// `make site_check` does both.
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseDocument, DomUtils } from "htmlparser2";

const root = fileURLToPath(new URL("..", import.meta.url));
export const out = join(root, "_site");
export const site = JSON.parse(readFileSync(join(root, "src/_data/site.json"), "utf8"));

if (!existsSync(join(out, "index.html"))) {
  throw new Error(`no build in ${out}: run make site_check`);
}

const walk = (dir) =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });

// Each file of the build, as a site path such as "/css/site.css".
export const files = walk(out).map((path) => "/" + relative(out, path).split(sep).join("/"));

export const read = (sitePath) => readFileSync(join(out, sitePath));
export const size = (sitePath) => statSync(join(out, sitePath)).size;

// The file that hosting serves for a site path, or undefined: "/" and
// "/dir/" serve index.html. S3 does not add ".html" to a bare path.
export function fileFor(sitePath) {
  const path = sitePath.endsWith("/") ? sitePath + "index.html" : sitePath;
  return files.includes(path) ? path : undefined;
}

export const isAbsolute = (url) => /^[a-z][a-z0-9+.-]*:/i.test(url) || url.startsWith("//");

// <link> rels that load a resource. Other rels, such as canonical, are links.
const loadRels = new Set(["stylesheet", "icon", "apple-touch-icon", "manifest", "preload", "modulepreload", "prefetch", "preconnect", "dns-prefetch"]);

function resourcesOf(el) {
  const name = el.name;
  const attr = (a) => el.attribs[a];
  if (name === "link") {
    const rels = (attr("rel") || "").toLowerCase().split(/\s+/);
    return rels.some((r) => loadRels.has(r)) && attr("href") ? [attr("href")] : [];
  }
  const urls = [];
  if (name === "style") urls.push(...cssUrls(DomUtils.textContent(el)));
  if (attr("style")) urls.push(...cssUrls(attr("style")));
  for (const a of ["src", "poster", "data"]) if (attr(a)) urls.push(attr(a));
  if (attr("srcset")) for (const part of attr("srcset").split(",")) urls.push(part.trim().split(/\s+/)[0]);
  if (name === "use" || name === "image") {
    const href = attr("href") || attr("xlink:href");
    if (href) urls.push(href);
  }
  return urls;
}

// One parsed page: its links (a and non-load link hrefs), the resources it
// loads, its ids, its headings in order, and its elements by name.
export function page(sitePath) {
  const doc = parseDocument(read(sitePath).toString("utf8"));
  const els = DomUtils.findAll(() => true, doc.children);
  const byName = (name) => els.filter((el) => el.name === name);
  const text = (el) => DomUtils.textContent(el).replace(/\s+/g, " ").trim();
  return {
    path: sitePath,
    els,
    byName,
    text,
    lang: byName("html")[0]?.attribs.lang,
    links: [
      ...byName("a").map((el) => el.attribs.href).filter(Boolean),
      ...byName("link").filter((el) => resourcesOf(el).length === 0).map((el) => el.attribs.href).filter(Boolean),
    ],
    resources: els.flatMap(resourcesOf),
    ids: new Set(els.map((el) => el.attribs?.id).filter(Boolean)),
    headings: els.filter((el) => /^h[1-6]$/.test(el.name)).map((el) => Number(el.name[1])),
    meta: (key) =>
      byName("meta").find((el) => el.attribs.property === key || el.attribs.name === key)?.attribs.content,
  };
}

export const pages = files.filter((f) => f.endsWith(".html")).map(page);

// The url() and @import targets of a CSS file.
export const cssRefs = (sitePath) => cssUrls(read(sitePath).toString("utf8"));

// The url() and @import targets in CSS text: a file, a <style> or a style="".
function cssUrls(css) {
  const refs = [];
  for (const m of css.matchAll(/url\(\s*(['"]?)([^'")]+)\1\s*\)/g)) refs.push(m[2]);
  for (const m of css.matchAll(/@import\s+(['"])([^'"]+)\1/g)) refs.push(m[2]);
  return refs;
}
