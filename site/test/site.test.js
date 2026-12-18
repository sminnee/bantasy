// The design rules of docs/homepage.md, checked on the built site.
import { test } from "node:test";
import assert from "node:assert/strict";
import { pages, files, fileFor, isAbsolute, cssRefs, read, size, site, page } from "./html.js";

const base = "https://site.invalid";
const cssFiles = files.filter((f) => f.endsWith(".css"));

// Each internal href of a page as a target file and fragment. A URL on the
// site's own origin, such as the canonical URL, counts as internal.
function resolve(from, href) {
  const url = new URL(href.startsWith(site.url) ? href.slice(site.url.length) || "/" : href, base + from);
  return { file: fileFor(decodeURIComponent(url.pathname)), fragment: decodeURIComponent(url.hash.slice(1)) };
}

test("each internal link, fragment and resource resolves", () => {
  const broken = [];
  const byPath = new Map(pages.map((p) => [p.path, p]));
  for (const p of pages) {
    const internal = [...p.links, ...p.resources].filter(
      (h) => !h.startsWith("mailto:") && !h.startsWith("data:") && (!isAbsolute(h) || h.startsWith(site.url)),
    );
    for (const href of internal) {
      const { file, fragment } = resolve(p.path, href);
      if (!file) broken.push(`${p.path}: ${href} (no file)`);
      else if (fragment && byPath.has(file) && !byPath.get(file).ids.has(fragment)) {
        broken.push(`${p.path}: ${href} (no id "${fragment}")`);
      }
    }
  }
  for (const css of cssFiles) {
    for (const ref of cssRefs(css).filter((r) => !isAbsolute(r))) {
      if (!resolve(css, ref).file) broken.push(`${css}: ${ref} (no file)`);
    }
  }
  assert.deepEqual(broken, []);
});

// WCAG 2.x relative luminance and contrast ratio.
function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// The tokens of each theme: the first :root block is dark, and the :root
// block inside the light media query overrides it.
function themes() {
  const css = read("/css/site.css").toString("utf8");
  const tokens = (block) => Object.fromEntries([...block.matchAll(/(--[\w-]+):\s*(#[0-9a-f]{6})\s*;/gi)].map((m) => [m[1], m[2]]));
  const dark = tokens(css.match(/:root\s*{([^}]*)}/)[1]);
  const light = { ...dark, ...tokens(css.match(/prefers-color-scheme:\s*light\)\s*{\s*:root[^{]*{([^}]*)}/)[1]) };
  return { dark, light };
}

test("each text token meets WCAG AA (4.5:1) on each background, in both themes", () => {
  const fails = [];
  for (const [name, t] of Object.entries(themes())) {
    const pairs = [];
    for (const fg of ["--text", "--muted", "--ban", "--allow"]) {
      for (const bg of ["--bg", "--surface"]) pairs.push([fg, bg]);
    }
    pairs.push(["--bg", "--ban"]); // the primary button
    for (const [fg, bg] of pairs) {
      assert.ok(t[fg] && t[bg], `${name}: ${fg} or ${bg} not found in site.css`);
      const ratio = contrast(t[fg], t[bg]);
      if (ratio < 4.5) fails.push(`${name}: ${fg} ${t[fg]} on ${bg} ${t[bg]} is ${ratio.toFixed(2)}:1`);
    }
  }
  assert.deepEqual(fails, []);
});

test("the home page weighs at most 250 000 bytes with each file it loads", () => {
  const home = page("/index.html");
  const loaded = new Set(["/index.html"]);
  for (const href of home.resources) {
    const file = resolve("/index.html", href).file;
    if (file) loaded.add(file);
  }
  for (const css of [...loaded].filter((f) => f.endsWith(".css"))) {
    for (const ref of cssRefs(css)) {
      const file = resolve(css, ref).file;
      if (file) loaded.add(file);
    }
  }
  const total = [...loaded].reduce((sum, f) => sum + size(f), 0);
  assert.ok(total <= 250_000, `${total} bytes: ${[...loaded].map((f) => `${f} ${size(f)}`).join(", ")}`);
});

test("no page or CSS file loads a resource from another host", () => {
  const remote = [];
  for (const p of pages) {
    for (const r of p.resources) if (isAbsolute(r) && !r.startsWith("data:")) remote.push(`${p.path}: ${r}`);
  }
  for (const css of cssFiles) {
    for (const r of cssRefs(css)) if (isAbsolute(r) && !r.startsWith("data:")) remote.push(`${css}: ${r}`);
  }
  assert.deepEqual(remote, []);
});

for (const p of pages) {
  test(`${p.path} has lang, one h1, no skipped heading level, and the landmarks`, () => {
    assert.ok(p.lang, "no lang on <html>");
    assert.equal(p.headings.filter((h) => h === 1).length, 1, "h1 count");
    let previous = 0;
    for (const level of p.headings) {
      assert.ok(level <= previous + 1, `h${level} after h${previous}`);
      previous = level;
    }
    for (const name of ["header", "nav", "main", "footer"]) {
      assert.ok(p.byName(name).length >= 1, `no <${name}>`);
    }
    assert.equal(p.byName("main").length, 1, "main count");
  });

  // The page's buttons come from scripts, so the browser check covers them.
  test(`${p.path}: each svg image has a label`, () => {
    for (const svg of p.byName("svg").filter((s) => s.attribs.role === "img")) {
      assert.ok(svg.attribs["aria-label"], "an svg with role=img and no aria-label");
    }
  });
}

test("the Open Graph tags give absolute URLs on the site, and each maps to a file", () => {
  const home = page("/index.html");
  const canonical = home.byName("link").find((el) => el.attribs.rel === "canonical")?.attribs.href;
  assert.equal(canonical, `${site.url}/`);
  assert.equal(home.meta("og:url"), `${site.url}/`);
  assert.equal(home.meta("og:image"), `${site.url}/og.png`);
  assert.equal(home.meta("twitter:card"), "summary_large_image");
  assert.equal(home.meta("description"), site.description);
  assert.equal(home.meta("og:description"), site.description);
  assert.ok(home.meta("og:title"), "no og:title");
  assert.ok(home.meta("og:image:alt"), "no og:image:alt");
  for (const url of [canonical, home.meta("og:url"), home.meta("og:image")]) {
    assert.ok(resolve("/", url).file, `${url} maps to no file`);
  }
});

test("og.png is a PNG of 1200×630", () => {
  const png = read("/og.png");
  assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], "PNG signature");
  assert.equal(png.toString("ascii", 12, 16), "IHDR");
  assert.equal(png.readUInt32BE(16), 1200, "width");
  assert.equal(png.readUInt32BE(20), 630, "height");
});

test("robots.txt names the sitemap, and sitemap.xml lists the canonical URL", () => {
  const robots = read("/robots.txt").toString("utf8");
  assert.match(robots, /^User-agent: \*$/m);
  assert.ok(robots.includes(`Sitemap: ${site.url}/sitemap.xml`), robots);
  const locs = [...read("/sitemap.xml").toString("utf8").matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  assert.deepEqual(locs, [`${site.url}/`]);
});

test("404.html is noindex and links home", () => {
  const p = page("/404.html");
  assert.equal(p.meta("robots"), "noindex");
  assert.ok(p.links.includes("/"), "no link to /");
});
