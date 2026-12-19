import { test } from "node:test";
import assert from "node:assert/strict";
import { decide, parsePolicy } from "../policy/policy.js";
import { scaffold } from "./init.js";

const doc = {
  openapi: "3.0.3",
  servers: [{ url: "/api/{version}", variables: { version: { default: "v3" } } }],
  components: { securitySchemes: { key: { type: "apiKey", in: "header", name: "X-Key" } } },
  paths: {
    "/pet/{petId}": { get: { operationId: "getPet" }, delete: { operationId: "deletePet" } },
    "/pet": { post: { operationId: "addPet" } },
    "/store/inventory": { get: { operationId: "inventory" } },
  },
};

test("init scaffolds a read_only policy: reads by first segment, every write listed but closed", () => {
  const text = scaffold(doc, { spec: "https://api.example.com/openapi.json", specSource: "https://api.example.com/openapi.json" });
  const p = parsePolicy(text, "/repo", { API_TOKEN: "t" });
  assert.equal(p.upstream.base_url, "https://api.example.com/api/v3");
  assert.deepEqual(p.upstream.allowed_hosts, ["api.example.com"]);
  assert.deepEqual(p.tools.allow.map((r) => r.raw), ["GET /pet/**", "GET /store/**"]);
  assert.equal(p.tools.unlock.length, 0);
  assert.match(text, /# {3}- "DELETE \/pet\/\*"\n {2}# {3}- "POST \/pet"/);
  assert.equal(decide(p, "GET", "/pet/{petId}").allow, true);
  assert.equal(decide(p, "DELETE", "/pet/{petId}").rule, "mode: read_only");
  assert.deepEqual(p.auth, { type: "api_key", token: "${API_TOKEN}", header: "X-Key" });
  assert.ok(p.limits && p.audit);
});

test("init leaves a placeholder when the spec names no absolute server", () => {
  const text = scaffold(doc, { spec: "./openapi.json", specSource: "/repo/openapi.json" });
  assert.match(text, /base_url: "\$\{API_BASE_URL\}"/);
  assert.equal(parsePolicy(text, "/repo", { API_BASE_URL: "http://localhost:3000" }).upstream.base_url, "http://localhost:3000");
});
