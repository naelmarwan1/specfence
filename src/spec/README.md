# spec/

OpenAPI 3.x and Swagger 2.0 loading and tool derivation.

Contract:
- Load a spec from a path or an http(s) URL, JSON or YAML. Swagger 2.0 converts to OpenAPI 3.0 (`swagger2.ts`): `body` and `formData` parameters become request bodies, `collectionFormat` becomes `style`, `definitions` become `components.schemas`. Its `host` and `basePath` become `servers`, which only `init` reads.
- External `$ref`s are bundled under `x-specfence-external`: a file spec may reference files in its own folder tree, a URL spec URLs on its own origin, at most 50 documents. Anything else refuses to load.
- Derive one MCP tool per operation that survives the policy filter. Tool naming: `<tag>_<operationId>` snake_case; without an operationId, `<tag>_<method>_<path>` minus the path segment that repeats the tag (`commands_get_boot_config`).
- A `$ref` to a schema the spec never defines reads as an open schema (`danglingRefs` lists them for `check`); any other dangling `$ref` refuses to load.
- Everything the model reads is cleaned: invisible and control characters removed, summaries capped at 300 characters, descriptions at 1000, `example(s)`, `externalDocs`, `xml` and `x-*` dropped from schemas.
- Parameters keep their `style` and `explode`; cookie parameters are kept. Two parameters with one name, or one named `body`, become `<in>_<name>` arguments.
- Request bodies: JSON first, then urlencoded, then multipart. Response schemas are kept for `replay --assert-schema`.
