import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inputSchema, loadSpec, operations, resolve, SpecError, toolName } from "./spec.js";

const doc = {
  openapi: "3.0.3",
  paths: {
    "/pet/{petId}": {
      parameters: [{ $ref: "#/components/parameters/PetId" }],
      get: { operationId: "getPetById", tags: ["pet"], summary: "Find pet by ID", parameters: [{ name: "verbose", in: "query", schema: { type: "boolean" } }] },
      delete: { operationId: "deletePet", tags: ["pet"], parameters: [{ name: "api_key", in: "header", schema: { type: "string" } }] },
    },
    "/store/inventory": { get: { tags: ["store"] } },
    "/things": {
      get: { operationId: "listThings", parameters: [{ name: "Authorization", in: "header" }, { name: "sid", in: "cookie" }, { name: "filter", in: "query", required: true, schema: { $ref: "#/components/schemas/Node" } }] },
    },
  },
  components: {
    parameters: { PetId: { name: "petId", in: "path", required: true, description: "ID of pet", schema: { type: "integer" } } },
    schemas: { Node: { type: "object", properties: { child: { $ref: "#/components/schemas/Node" } } } },
  },
};

test("operations: one per method, names are <tag>_<operationId> snake_case", () => {
  const ops = operations(doc);
  assert.deepEqual(
    ops.map((o) => `${o.method} ${o.path} ${o.name}`),
    ["GET /pet/{petId} pet_get_pet_by_id", "DELETE /pet/{petId} pet_delete_pet", "GET /store/inventory store_get_store_inventory", "GET /things list_things"],
  );
});

test("parameters: path-level refs merge in, reserved headers and cookies drop out", () => {
  const [get, del, , things] = operations(doc);
  assert.deepEqual(get.params.map((p) => `${p.in}:${p.name}`), ["path:petId", "query:verbose"]);
  assert.deepEqual(del.params.map((p) => `${p.in}:${p.name}`), ["path:petId", "header:api_key"]);
  assert.deepEqual(things.params.map((p) => p.name), ["filter"]);
});

test("inputSchema: properties carry descriptions, path params are required", () => {
  assert.deepEqual(inputSchema(operations(doc)[0]), {
    type: "object",
    properties: { petId: { type: "integer", description: "ID of pet" }, verbose: { type: "boolean" } },
    required: ["petId"],
  });
});

test("resolve: a recursive schema stops at the cycle instead of looping", () => {
  const node = resolve(doc, { $ref: "#/components/schemas/Node" }) as any;
  assert.equal(node.type, "object");
  assert.deepEqual(node.properties.child, {});
  assert.throws(() => resolve(doc, { $ref: "other.yaml#/X" }), /external \$ref/);
  assert.throws(() => resolve(doc, { $ref: "#/components/schemas/Missing" }), /unresolved/);
});

test("toolName: no doubled tag, duplicates get a suffix, odd ids still snake", () => {
  assert.equal(toolName("get", "/x", { operationId: "pet_list", tags: ["pet"] }), "pet_list");
  assert.equal(toolName("get", "/x", { operationId: "listHTTPRoutes" }), "list_http_routes");
  const ops = operations({ openapi: "3.1.0", paths: { "/a": { get: { operationId: "x" } }, "/b": { get: { operationId: "x" } } } });
  assert.deepEqual(ops.map((o) => o.name), ["x", "x_2"]);
});

test("loadSpec: reads YAML or JSON files, rejects Swagger 2.0", async () => {
  const dir = mkdtempSync(join(tmpdir(), "specfence-"));
  writeFileSync(join(dir, "a.yaml"), "openapi: 3.1.0\npaths: {}\n");
  writeFileSync(join(dir, "b.json"), JSON.stringify({ swagger: "2.0", paths: {} }));
  assert.equal((await loadSpec(join(dir, "a.yaml"))).openapi, "3.1.0");
  await assert.rejects(loadSpec(join(dir, "b.json")), /swagger 2\.0/);
  await assert.rejects(loadSpec(join(dir, "missing.json")), SpecError);
});

test("a JSON request body becomes the body argument; other content types are left out", () => {
  const ops = operations({
    openapi: "3.0.3",
    paths: {
      "/pet": {
        post: { operationId: "addPet", requestBody: { required: true, description: "the pet", content: { "application/xml": { schema: { type: "string" } }, "application/json; charset=utf-8": { schema: { $ref: "#/components/schemas/Pet" } } } } },
        put: { operationId: "updatePet", requestBody: { content: { "application/x-www-form-urlencoded": { schema: { type: "object" } } } } },
      },
    },
    components: { schemas: { Pet: { type: "object", properties: { name: { type: "string" } } } } },
  });
  assert.deepEqual(inputSchema(ops[0]), { type: "object", properties: { body: { type: "object", properties: { name: { type: "string" } }, description: "the pet" } }, required: ["body"] });
  assert.equal(ops[1].body, undefined);
  assert.throws(
    () => operations({ openapi: "3.0.3", paths: { "/x": { post: { parameters: [{ name: "body", in: "query" }], requestBody: { content: { "application/json": {} } } } } } }),
    /collides/,
  );
});
