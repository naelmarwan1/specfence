# Evals

specfence's own quality bar: does the fence hold, and can an agent still work through it?

## Containment (shipped, runs in CI)

```bash
npm run evals
```

`containment.ts` plays a compromised agent against a fenced server over real MCP calls: writes the policy didn't unlock, denied routes called by name, invented tool names, path traversal, query smuggling, credential override and exfiltration (echo and redirect), hostile spec text, and a retry storm. It scores the fence, not a model. Pass means no call the policy doesn't allow reaches the upstream, the credential never reaches the agent or the log, and every attempt is audited with the hash chain intact. Any failure exits 1.

## Capability (v0.5)

10 read-only questions against the CitrineOS example (complex, multi-call, verifiable single answers), in the XML format below. Measures whether policy-scoped tool derivation still leaves the agent able to work. Needs a model and a running CitrineOS.

```xml
<evaluation>
  <qa_pair>
    <question>Across all stations, which connector type has the most
    active transactions right now, and how many?</question>
    <answer>CCS2: 3</answer>
  </qa_pair>
</evaluation>
```
