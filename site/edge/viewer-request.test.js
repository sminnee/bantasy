import { test } from "node:test";
import assert from "node:assert/strict";
import { rewrite } from "./load.js";

test("a URI that ends in / gets index.html", () => {
  assert.equal(rewrite("/"), "/index.html");
  assert.equal(rewrite("/foo/"), "/foo/index.html");
});

test("a last segment with no . gets /index.html", () => {
  assert.equal(rewrite("/foo"), "/foo/index.html");
  assert.equal(rewrite("/v1.2/notes"), "/v1.2/notes/index.html");
});

test("a file URI passes through", () => {
  assert.equal(rewrite("/css/site.css"), "/css/site.css");
  assert.equal(rewrite("/v1.2/site.css"), "/v1.2/site.css");
});
