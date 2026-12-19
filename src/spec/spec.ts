import { readFile } from "node:fs/promises";
import { dirname, resolve as resolvePath, sep } from "node:path";
import { parse } from "yaml";
import { fromSwagger2 } from "./swagger2.js";

/** Any problem with the spec. Callers refuse to start on it. */
export class SpecError extends Error {}

export interface Param {
  name: string; // on the wire
  arg: string; // the tool argument: the name, or <in>_<name> when two locations share it or it is "body"
  in: "path" | "query" | "header" | "cookie";
  required: boolean;
  schema: Record<string, unknown>;
  description?: string;
  style: string; // OpenAPI serialization: form, spaceDelimited, pipeDelimited, deepObject, simple, label, matrix
  explode: boolean;
}

export interface Operation {
  name: string; // the MCP tool name
  method: string; // upper case
  path: string; // the spec's path template, e.g. /pet/{petId}
  summary?: string;
  description?: string;
  params: Param[];
  body?: { type: string; required: boolean; schema: Record<string, unknown>; description?: string }; // JSON or form request body, passed as the "body" argument
  responses: Record<string, Record<string, unknown>>; // JSON response schemas by status key ("200", "2XX", "DEFAULT"), for replay --assert-schema
}

type Doc = Record<string, any>;

const METHODS = ["get", "head", "options", "trace", "post", "put", "patch", "delete"];
// OpenAPI says header parameters with these names are ignored; specfence also never lets the agent set them.
const RESERVED_HEADERS = ["accept", "content-type", "authorization"];
const JSON_TYPE = /^application\/(.+\+)?json\b/i;
const FORM_TYPES = ["application/x-www-form-urlencoded", "multipart/form-data"];
const STYLES: Record<Param["in"], string[]> = { path: ["simple", "label", "matrix"], query: ["form", "spaceDelimited", "pipeDelimited", "deepObject"], header: ["simple"], cookie: ["form"] };

/**
 * Invisible characters a hostile spec can hide instructions in: control characters (tab and newline survive),
 * soft hyphen, zero-width and bidi controls, BOM, and Unicode tag characters.
 */
export const INVISIBLE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]|[\u{E0000}-\u{E007F}]/gu;

/** Spec prose as the model may see it: invisible characters removed, length capped. */
export function clean(s: unknown, max: number): string | undefined {
  if (typeof s !== "string") return undefined;
  const t = s.replace(INVISIBLE, "").trim();
  if (!t) return undefined;
  return t.length > max ? `${t.slice(0, max)}…` : t;
}

const SCHEMA_MAPS = ["properties", "patternProperties", "$defs", "definitions", "dependentSchemas"];
const VALUES = ["enum", "const", "default", "required"]; // data, copied as is

/** A schema as the model may see it: examples, extensions and external docs dropped, prose cleaned. Validation keywords stay. */
export function cleanSchema(s: unknown): any {
  if (Array.isArray(s)) return s.map(cleanSchema);
  if (!s || typeof s !== "object") return s;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(s)) {
    if (k === "example" || k === "examples" || k === "externalDocs" || k === "xml" || k.startsWith("x-")) continue;
    if (k === "description" || k === "title") {
      const t = clean(v, 300);
      if (t) out[k] = t;
    } else if (VALUES.includes(k)) out[k] = v;
    else if (SCHEMA_MAPS.includes(k) && v && typeof v === "object" && !Array.isArray(v))
      out[k] = Object.fromEntries(Object.entries(v).map(([name, sub]) => [name, cleanSchema(sub)]));
    else out[k] = cleanSchema(v);
  }
  return out;
}

const EXTERNAL = "x-specfence-external";
const MAX_DOCUMENTS = 50;
const isUrl = (s: string) => /^https?:\/\//i.test(s);

/** Load an OpenAPI 3.x or Swagger 2.0 document from a path or an http(s) URL, JSON or YAML, with its external $refs bundled in. */
export async function loadSpec(source: string): Promise<Doc> {
  const root = await readDoc(source);
  if (!root || typeof root !== "object") throw new SpecError("spec is not an object");
  const doc = await bundle(root as Doc, source);
  if (doc.swagger === "2.0") return fromSwagger2(doc);
  if (typeof doc.openapi !== "string" || !doc.openapi.startsWith("3."))
    throw new SpecError(`only OpenAPI 3.x and Swagger 2.0 are supported; this document has ${"swagger" in doc ? `swagger ${doc.swagger}` : "no openapi field"}`);
  return doc;
}

async function readDoc(location: string): Promise<unknown> {
  let text: string;
  try {
    if (isUrl(location)) {
      const res = await fetch(location, { signal: AbortSignal.timeout(30_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      text = await res.text();
    } else {
      text = await readFile(location, "utf8");
    }
  } catch (e) {
    throw new SpecError(`cannot load spec ${location}: ${(e as Error).message}`);
  }
  try {
    return parse(text); // YAML is a superset of JSON
  } catch (e) {
    throw new SpecError(`${location} is neither JSON nor YAML: ${(e as Error).message}`);
  }
}

/** Embeds every externally referenced document under x-specfence-external and rewrites each $ref to point inside the one document. */
async function bundle(root: Doc, source: string): Promise<Doc> {
  const rootLoc = isUrl(source) ? new URL(source).href : resolvePath(source);
  const docs: unknown[] = [];
  const index = new Map<string, number>();
  const visit = async (node: unknown, at: string, prefix: string): Promise<unknown> => {
    if (Array.isArray(node)) return Promise.all(node.map((n) => visit(n, at, prefix)));
    if (!node || typeof node !== "object") return node;
    const out: Doc = {};
    for (const [k, v] of Object.entries(node)) out[k] = k === "$ref" && typeof v === "string" ? await ref(v, at, prefix) : await visit(v, at, prefix);
    return out;
  };
  const ref = async (r: string, at: string, prefix: string): Promise<string> => {
    const hash = r.indexOf("#");
    const file = hash < 0 ? r : r.slice(0, hash);
    const fragment = hash < 0 ? "" : r.slice(hash + 1);
    if (!file) return `${prefix}${fragment}`;
    const loc = locate(file, at, rootLoc);
    let i = index.get(loc);
    if (i === undefined) {
      if (docs.length >= MAX_DOCUMENTS) throw new SpecError(`spec references more than ${MAX_DOCUMENTS} documents`);
      i = docs.length;
      index.set(loc, i);
      docs.push(undefined); // claimed before loading, so reference cycles between files terminate
      docs[i] = await visit(await readDoc(loc), loc, `#/${EXTERNAL}/${i}`);
    }
    return `#/${EXTERNAL}/${i}${fragment}`;
  };
  const out = (await visit(root, rootLoc, "#")) as Doc;
  if (docs.length) out[EXTERNAL] = docs;
  return out;
}

/** Where an external $ref points. A file spec may reference files in its own folder tree; a URL spec, URLs on its own origin. */
function locate(file: string, at: string, root: string): string {
  if (isUrl(root)) {
    const u = new URL(file, at);
    if (u.origin !== new URL(root).origin) throw new SpecError(`external $ref ${file} leaves the spec's origin ${new URL(root).origin}`);
    u.hash = "";
    return u.href;
  }
  if (isUrl(file)) throw new SpecError(`external $ref ${file}: a spec loaded from a file may only reference files`);
  const p = resolvePath(dirname(at), decodeURIComponent(file));
  const dir = dirname(root);
  if (!p.startsWith(dir + sep)) throw new SpecError(`external $ref ${file} leaves the spec's folder ${dir}`);
  return p;
}

/** Every operation in the spec, with parameters resolved and a unique tool name. Policy filtering happens elsewhere. */
export function operations(doc: Doc): Operation[] {
  const used = new Set<string>();
  const out: Operation[] = [];
  for (const [path, rawItem] of Object.entries(doc.paths ?? {})) {
    const item = resolve(doc, rawItem) as Doc;
    const pathLevel = (item.parameters ?? []) as unknown[];
    for (const method of METHODS) {
      const op = item[method] as Doc | undefined;
      if (!op) continue;
      const byKey = new Map<string, Param>();
      for (const p of [...pathLevel, ...((op.parameters ?? []) as unknown[])]) {
        const param = toParam(doc, p);
        if (param) byKey.set(`${param.in}:${param.name}`, param); // operation-level overrides path-level
      }
      const name = unique(toolName(method, path, op), used);
      const body = toBody(doc, op.requestBody);
      const params = [...byKey.values()];
      // A path id and a query id, or a parameter named like the body argument, become <in>_<name>.
      const args = new Set<string>(body ? ["body"] : []);
      const clash = (p: Param) => (body !== undefined && p.name === "body") || params.some((q) => q !== p && q.name === p.name);
      for (const p of params) p.arg = unique(clash(p) ? `${p.in}_${p.name}` : p.name, args);
      out.push({
        name,
        method: method.toUpperCase(),
        path,
        summary: clean(op.summary, 300),
        description: clean(op.description, 1000),
        params,
        body,
        responses: toResponses(op.responses),
      });
    }
  }
  return out;
}

/** JSON Schema for a tool's arguments: one property per parameter, plus "body". */
export function inputSchema(op: Operation): Record<string, unknown> {
  const properties: Record<string, unknown> = {};
  for (const p of op.params) properties[p.arg] = p.description ? { ...p.schema, description: p.description } : p.schema;
  if (op.body) properties.body = op.body.description ? { ...op.body.schema, description: op.body.description } : op.body.schema;
  const required = op.params.filter((p) => p.required).map((p) => p.arg);
  if (op.body?.required) required.push("body");
  return { type: "object", properties, ...(required.length ? { required } : {}) };
}

/** `<tag>_<operationId>` in snake_case; method and path when there is no operationId. */
export function toolName(method: string, path: string, op: Doc): string {
  const tag = Array.isArray(op.tags) && typeof op.tags[0] === "string" ? snake(op.tags[0]) : "";
  const fromPath = () => `${method} ${path.split("/").filter((s) => !tag || snake(s) !== tag).join("/")}`;
  const id = typeof op.operationId === "string" && op.operationId ? op.operationId : fromPath();
  const base = snake(id);
  return (tag && !base.startsWith(`${tag}_`) ? `${tag}_${base}` : base).slice(0, 60) || "operation";
}

function toParam(doc: Doc, raw: unknown): Param | undefined {
  const p = resolve(doc, raw) as Doc;
  if (!(p.in in STYLES)) return undefined;
  if (typeof p.name !== "string") throw new SpecError("a parameter has no name");
  if (p.in === "header" && RESERVED_HEADERS.includes(p.name.toLowerCase())) return undefined;
  const loc = p.in as Param["in"];
  // An unknown style falls back to the location's default: the upstream rejects a wrong encoding, nothing leaves the route.
  const style = STYLES[loc].includes(p.style) ? (p.style as string) : STYLES[loc][0];
  return {
    name: p.name,
    arg: p.name,
    in: loc,
    required: loc === "path" || p.required === true,
    schema: p.schema && typeof p.schema === "object" ? cleanSchema(resolve(doc, p.schema)) : { type: "string" },
    description: clean(p.description, 300),
    style,
    explode: typeof p.explode === "boolean" ? p.explode : style === "form",
  };
}

function toBody(doc: Doc, raw: unknown): Operation["body"] {
  if (!raw) return undefined;
  const rb = resolve(doc, raw) as Doc;
  const types = Object.keys(rb.content ?? {});
  // shortcut: JSON first, then urlencoded and multipart forms with text fields; XML and binary bodies are not sent.
  const type = types.find((t) => JSON_TYPE.test(t)) ?? types.find((t) => FORM_TYPES.includes(t.split(";")[0].trim().toLowerCase()));
  if (!type) return undefined;
  const schema = rb.content[type].schema;
  return {
    type: JSON_TYPE.test(type) ? type.trim() : type.split(";")[0].trim().toLowerCase(),
    required: rb.required === true,
    schema: schema && typeof schema === "object" ? cleanSchema(schema) : {},
    description: clean(rb.description, 300),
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
const SCHEMAS = "#/components/schemas/";

const lookup = (doc: Doc, ref: string): unknown =>
  ref
    .slice(2)
    .split("/")
    .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"))
    .reduce<any>((o, k) => (o && typeof o === "object" ? o[k] : undefined), doc);

/** Schema $refs that point at nothing. resolve() reads each as an open schema; check lists them. */
export function danglingRefs(doc: Doc): string[] {
  const refs = new Set(JSON.stringify(doc).match(/"\$ref":"#\/components\/schemas\/[^"]*"/g) ?? []);
  return [...refs].map((r) => JSON.parse(`{${r}}`).$ref as string).filter((r) => lookup(doc, r) === undefined).sort();
}

export function resolve(doc: Doc, node: unknown, seen: ReadonlySet<string> = new Set()): unknown {
  if (Array.isArray(node)) return node.map((n) => resolve(doc, n, seen));
  if (!node || typeof node !== "object") return node;
  const ref = (node as Doc).$ref;
  if (typeof ref === "string") {
    if (!ref.startsWith("#/")) throw new SpecError(`external $ref is not supported: ${ref}`);
    if (seen.has(ref)) return {};
    const target = lookup(doc, ref);
    // A missing schema only loosens validation, which the upstream still does; a missing parameter or body would
    // change what is sent, so it refuses to load.
    if (target === undefined && ref.startsWith(SCHEMAS)) return {};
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
