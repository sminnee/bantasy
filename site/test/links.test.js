// Each external link of the built site answers below 400. The site's own
// origin is not live yet, so its URLs are checked as files in site.test.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { pages, site } from "./html.js";

// A rate limit (429), a server error or no answer gets two more tries, after
// 1 s and 3 s. Another status is final.
const waits = [1000, 3000];
const transient = (s) => typeof s !== "number" || s === 429 || s >= 500;

async function status(url) {
  let last;
  for (let i = 0; i <= waits.length; i++) {
    if (i > 0) await new Promise((r) => setTimeout(r, waits[i - 1]));
    try {
      const res = await fetch(url, {
        redirect: "follow",
        headers: { "User-Agent": "bantasy-site-check" },
        signal: AbortSignal.timeout(10_000),
      });
      await res.body?.cancel();
      if (res.status < 400) return res.status;
      last = res.status;
    } catch (err) {
      last = err.name === "TimeoutError" ? "no answer in 10 s" : err.message;
    }
    if (!transient(last)) break;
  }
  return last;
}

test("each external link answers below 400", async () => {
  const urls = new Set(
    pages.flatMap((p) => p.links).filter((h) => /^https?:\/\//.test(h) && !h.startsWith(site.url)),
  );
  const results = await Promise.all([...urls].map(async (url) => [url, await status(url)]));
  const failed = results.filter(([, s]) => typeof s !== "number" || s >= 400).map(([u, s]) => `${u}: ${s}`);
  assert.deepEqual(failed, []);
});
