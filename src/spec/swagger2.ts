import { resolve } from "./spec.js";

type Doc = Record<string, any>;

const METHODS = ["get", "head", "options", "post", "put", "patch", "delete"];
const PARAM_META = ["name", "in", "required", "description", "collectionFormat", "allowEmptyValue"];
const STYLE: Record<string, { style: string; explode: boolean }> = {
  csv: { style: "form", explode: false },
  multi: { style: "form", explode: true },
  ssv: { style: "spaceDelimited", explode: false },
  pipes: { style: "pipeDelimited", explode: false },
  tsv: { style: "form", explode: false }, // shortcut: no OpenAPI 3 equivalent; sent comma-separated
};

/**
 * A Swagger 2.0 document reshaped into the OpenAPI 3.0 parts specfence reads: paths, parameters, request bodies,
 * response schemas and security schemes. Hosts and base paths are ignored: the policy's upstream decides where calls go.
 */
export function fromSwagger2(doc: Doc): Doc {
  const swagger = rewriteRefs(doc) as Doc;
  // A lookup document where #/parameters, #/responses and the rewritten #/components/schemas all resolve.
  const lookup = { ...swagger, components: { schemas: swagger.definitions ?? {} } };
  const consumes: string[] = swagger.consumes ?? ["application/json"];
  const produces: string[] = swagger.produces ?? ["application/json"];
  const paths: Doc = {};

  for (const [path, rawItem] of Object.entries((swagger.paths ?? {}) as Doc)) {
    const item = resolve(lookup, rawItem) as Doc;
    paths[path] = {};
    for (const method of METHODS) {
      const op = item[method] as Doc | undefined;
      if (!op) continue;
      const byKey = new Map<string, Doc>();
      for (const p of [...(item.parameters ?? []), ...(op.parameters ?? [])] as Doc[]) byKey.set(`${p.in}:${p.name}`, p);
      const all = [...byKey.values()];
      const opConsumes: string[] = op.consumes ?? consumes;
      const opProduces: string[] = op.produces ?? produces;
      const json = (types: string[]) => types.find((t) => /json/i.test(t)) ?? "application/json";

      const body = all.find((p) => p.in === "body");
      const form = all.filter((p) => p.in === "formData");
      let requestBody: Doc | undefined;
      if (body) requestBody = { required: body.required === true, description: body.description, content: { [json(opConsumes)]: { schema: body.schema ?? {} } } };
      else if (form.length) {
        const multipart = opConsumes.includes("multipart/form-data") || form.some((p) => p.type === "file");
        const schema = {
          type: "object",
          properties: Object.fromEntries(form.map((p) => [p.name, p.type === "file" ? { type: "string", format: "binary" } : schemaOf(p)])),
          required: form.filter((p) => p.required).map((p) => p.name),
        };
        requestBody = { content: { [multipart ? "multipart/form-data" : "application/x-www-form-urlencoded"]: { schema } } };
      }

      const responses: Doc = {};
      for (const [code, r] of Object.entries((op.responses ?? {}) as Doc))
        responses[code] = { description: r.description ?? "", ...(r.schema ? { content: { [json(opProduces)]: { schema: r.schema } } } : {}) };

      paths[path][method] = {
        ...pick(op, ["operationId", "summary", "description", "tags", "deprecated"]),
        parameters: all
          .filter((p) => p.in !== "body" && p.in !== "formData")
          .map((p) => ({
            ...pick(p, ["name", "in", "required", "description"]),
            schema: schemaOf(p),
            ...(p.type === "array" ? STYLE[p.collectionFormat ?? "csv"] ?? STYLE.csv : {}),
          })),
        ...(requestBody ? { requestBody } : {}),
        responses,
      };
    }
  }

  const schemes: Doc = {};
  for (const [name, s] of Object.entries((swagger.securityDefinitions ?? {}) as Doc))
    schemes[name] = s.type === "basic" ? { type: "http", scheme: "basic" } : s.type === "apiKey" ? { type: "apiKey", in: s.in, name: s.name } : { type: s.type };

  return {
    openapi: "3.0.3",
    info: swagger.info,
    ...(swagger.host ? { servers: [{ url: `${swagger.schemes?.[0] ?? "https"}://${swagger.host}${swagger.basePath ?? ""}` }] } : {}),
    paths,
    components: { schemas: swagger.definitions ?? {}, securitySchemes: schemes },
    ...pick(swagger, ["security", "x-specfence-external"]),
  };
}

/** A Swagger parameter's type keywords, as an OpenAPI 3 schema. */
function schemaOf(p: Doc): Doc {
  return Object.fromEntries(Object.entries(p).filter(([k]) => !PARAM_META.includes(k)));
}

function pick(o: Doc, keys: string[]): Doc {
  return Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]));
}

function rewriteRefs(node: unknown): unknown {
  if (Array.isArray(node)) return node.map(rewriteRefs);
  if (!node || typeof node !== "object") return node;
  return Object.fromEntries(
    Object.entries(node).map(([k, v]) => [k, k === "$ref" && typeof v === "string" ? v.replace(/^#\/definitions\//, "#/components/schemas/") : rewriteRefs(v)]),
  );
}
