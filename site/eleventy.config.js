import { existsSync } from "node:fs";

// Fontsource packages hold the four fonts; the build copies one Latin WOFF2
// file of each, so the repo holds no binary font.
const fonts = {
  "node_modules/@fontsource/pirata-one/files/pirata-one-latin-400-normal.woff2":
    "fonts/pirata-one-latin-400-normal.woff2",
  "node_modules/@fontsource/im-fell-english/files/im-fell-english-latin-400-normal.woff2":
    "fonts/im-fell-english-latin-400-normal.woff2",
  "node_modules/@fontsource/im-fell-english-sc/files/im-fell-english-sc-latin-400-normal.woff2":
    "fonts/im-fell-english-sc-latin-400-normal.woff2",
  "node_modules/@fontsource-variable/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2":
    "fonts/jetbrains-mono-latin-wght-normal.woff2",
};

export default function (eleventyConfig) {
  // A missing passthrough source copies nothing and gives no error, so a
  // Fontsource rename would build a page with fallback fonts.
  for (const src of Object.keys(fonts)) {
    if (!existsSync(src)) throw new Error(`font file not found: ${src}`);
  }
  eleventyConfig.addPassthroughCopy({ "src/css": "css" });
  eleventyConfig.addPassthroughCopy({ "src/js": "js" });
  eleventyConfig.addPassthroughCopy({ "src/og.png": "og.png" });
  eleventyConfig.addPassthroughCopy(fonts);

  // Maelstrom gives the dev certificate in .env. Without it, serve HTTP.
  const cert = process.env.DEV_TLS_CERT;
  const key = process.env.DEV_TLS_KEY;
  eleventyConfig.setServerOptions({
    https: cert && key ? { cert, key } : {},
    // Fail on a busy port: the next port can be another worktree's.
    portReassignmentRetryCount: 0,
  });

  return {
    dir: { input: "src", output: "_site" },
  };
}
