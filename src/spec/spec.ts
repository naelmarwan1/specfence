import { readFile } from "node:fs/promises";
import { parse } from "yaml";

/** Any problem with the spec. Callers refuse to start on it. */
export class SpecError extends Error {}

export interface Param {
  name: string;
  in: "path" | "query" | "header";
  required: boolean;
  schema: Record<string, unknown>;
  description?: string;
}

export interface Operation {
  name: string; // the MCP tool name
  method: string; // upper case
  path: string; // the spec's path template, e.g. /pet/{petId}
  summary?: string;
  description?: string;
  params: Param[];
  body?: { required: boolean; schema: Record<string, unknown>; description?: string }; // a JSON request body, passed as the "body" argument
  responses: Record<string, Record<string, unknown>>; // JSON response schemas by status key ("200", "2XX", "DEFAULT"), for replay --assert-schema
}

type Doc = Record<string, any>;

const METHODS = ["get", "head", "options", "trace", "post", "put", "patch", "delete"];
// OpenAPI says header parameters with these names are ignored; specfence also never lets the agent set them.
const RESERVED_HEADERS = ["accept", "content-type", "authorization"];
const JSON_TYPE = /^application\/(.+\+)?json\b/i;

/** Load an OpenAPI 3.x document from a path or an http(s) URL. JSON or YAML. */
export async function loadSpec(source: string): Promise<Doc> {
  let text: string;
  try {
    if (/^https?:\/\//i.test(source)) {
      const res = await fetch(source, { signal: AbortSignal.timeout(30_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      text = await res.text();
    } else {
      text = await readFile(source, "utf8");
    }
  } catch (e) {
    throw new SpecError(`cannot load spec ${source}: ${(e as Error).message}`);
  }
  let doc: unknown;
  try {
    doc = parse(text); // YAML is a superset of JSON
  } catch (e) {
    throw new SpecError(`spec is neither JSON nor YAML: ${(e as Error).message}`);
  }
  if (!doc || typeof doc !== "object") throw new SpecError("spec is not an object");
  const version = (doc as Doc).openapi;
  if (typeof version !== "string" || !version.startsWith("3."))
    throw new SpecError(`only OpenAPI 3.x is supported; this document has ${"swagger" in (doc as Doc) ? `swagger ${(doc as Doc).swagger}` : "no openapi field"}`);
  return doc as Doc;
}

/** Every operation in the spec, with parameters resolved and a unique tool name. Policy filtering happens elsewhere. */
export function operations(doc: Doc): Operation[] {
  const used = new Set<string>();
  const out: Operation[] = [];
  for (const [path, rawItem] of Object.entries(doc.paths ?? {})) {
    const item = resolve(doc, rawItem) as Doc;
    const shared = (item.parameters ?? []) as unknown[];
    for (const method of METHODS) {
      const op = item[method] as Doc | undefined;
      if (!op) continue;
      const params = new Map<string, Param>();
      for (const p of [...shared, ...((op.parameters ?? []) as unknown[])]) {
        const param = toParam(doc, p);
        if (param) params.set(`${param.in}:${param.name}`, param); // operation-level overrides path-level
      }
      const name = unique(toolName(method, path, op), used);
      const body = toBody(doc, op.requestBody);
      if (body && [...params.values()].some((p) => p.name === "body"))
        throw new SpecError(`${method.toUpperCase()} ${path} has a parameter named "body", which collides with its request body argument`);
      out.push({
        name,
        method: method.toUpperCase(),
        path,
        summary: typeof op.summary === "string" ? op.summary : undefined,
        description: typeof op.description === "string" ? op.description : undefined,
        params: [...params.values()],
        body,
        responses: toResponses(op.responses),
      });
    }
  }
  return out;
}

/** JSON Schema for a tool's arguments: one property per parameter. */
export function inputSchema(op: Operation): Record<string, unknown> {
  const properties: Record<string, unknown> = {};
  for (const p of op.params) {
    // shortcut: a path and a query parameter with the same name collide here; namespace by location if a real spec needs it.
    properties[p.name] = p.description ? { ...p.schema, description: p.description } : p.schema;
  }
  if (op.body) properties.body = op.body.description ? { ...op.body.schema, description: op.body.description } : op.body.schema;
  const required = op.params.filter((p) => p.required).map((p) => p.name);
  if (op.body?.required) required.push("body");
  return { type: "object", properties, ...(required.length ? { required } : {}) };
}

/** `<tag>_<operationId>` in snake_case; method and path when there is no operationId. */
export function toolName(method: string, path: string, op: Doc): string {
  const id = typeof op.operationId === "string" && op.operationId ? op.operationId : `${method} ${path}`;
  const tag = Array.isArray(op.tags) && typeof op.tags[0] === "string" ? snake(op.tags[0]) : "";
  const base = snake(id);
  return (tag && !base.startsWith(`${tag}_`) ? `${tag}_${base}` : base).slice(0, 60) || "operation";
}

function toParam(doc: Doc, raw: unknown): Param | undefined {
  const p = resolve(doc, raw) as Doc;
  if (p.in !== "path" && p.in !== "query" && p.in !== "header") return undefined; // shortcut: cookie params are not sent; add when a spec needs them
  if (typeof p.name !== "string") throw new SpecError("a parameter has no name");
  if (p.in === "header" && RESERVED_HEADERS.includes(p.name.toLowerCase())) return undefined;
  return {
    name: p.name,
    in: p.in,
    required: p.in === "path" || p.required === true,
    schema: p.schema && typeof p.schema === "object" ? (resolve(doc, p.schema) as Record<string, unknown>) : { type: "string" },
    description: typeof p.description === "string" ? p.description : undefined,
  };
}

function toBody(doc: Doc, raw: unknown): Operation["body"] {
  if (!raw) return undefined;
  const rb = resolve(doc, raw) as Doc;
  // shortcut: only JSON bodies are sent; form and multipart bodies are left out until a spec needs them.
  const type = Object.keys(rb.content ?? {}).find((t) => JSON_TYPE.test(t));
  if (!type) return undefined;
  const schema = rb.content[type].schema;
  return {
    required: rb.required === true,
    schema: schema && typeof schema === "object" ? (schema as Record<string, unknown>) : {},
    description: typeof rb.description === "string" ? rb.description : undefined,
  };
}

/** The JSON schema of each declared response. The path item was already resolved, so there are no $refs left. */
function toResponses(raw: unknown): Operation["responses"] {
  const out: Operation["responses"] = {};
  for (const [code, r] of Object.entries((raw ?? {}) as Doc)) {
    const type = Object.keys(r?.content ?? {}).find((t) => JSON_TYPE.test(t));
    const schema = type && r.content[type].schema;
    if (schema && typeof schema === "object") out[code.toUpperCase()] = schema;
  }
  return out;
}

/** Inline internal $refs. A reference cycle becomes an open schema ({}), so recursive types never loop. */
export function resolve(doc: Doc, node: unknown, seen: ReadonlySet<string> = new Set()): unknown {
  if (Array.isArray(node)) return node.map((n) => resolve(doc, n, seen));
  if (!node || typeof node !== "object") return node;
  const ref = (node as Doc).$ref;
  if (typeof ref === "string") {
    if (!ref.startsWith("#/")) throw new SpecError(`external $ref is not supported: ${ref}`);
    if (seen.has(ref)) return {};
    const target = ref
      .slice(2)
      .split("/")
      .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"))
      .reduce<any>((o, k) => (o && typeof o === "object" ? o[k] : undefined), doc);
    if (target === undefined) throw new SpecError(`unresolved $ref: ${ref}`);
    return resolve(doc, target, new Set(seen).add(ref));
  }
  return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, resolve(doc, v, seen)]));
}

function snake(s: string): string {
  return s
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

function unique(name: string, used: Set<string>): string {
  let n = name;
  for (let i = 2; used.has(n); i++) n = `${name}_${i}`;
  used.add(n);
  return n;
}
