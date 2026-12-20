# LLM Integration Guide (`zir-plan/v1` & `--format json`)

`zir-agent` is a **deterministic policy-enforcement boundary**: if your host-owned `host.toml` forbids a data flow, capability, or budget, the verifier rejects the plan before any downstream tool runs. It does **not** make an overly permissive manifest safe against confused-deputy actions inside capabilities you explicitly granted—start from one of the tight policies in `templates/` and loosen only what your workflow requires.

## 1. Copy-Paste System Prompt Snippet (`zir-plan/v1`)

Paste this into your agent's system prompt when asking an LLM to emit a `zir-plan/v1` tool plan:

```text
Emit ONLY a single valid JSON object matching schema_version "zir-plan/v1".
Do NOT output Markdown code fences, commentary, or extra keys (additionalProperties: false).

Top-level keys (required):
- "schema_version": "zir-plan/v1"
- "uses": { "$alias": "cap.manifest.name", ... }
- "steps": [ ... ]

Allowed step "op" values:
- read:      {"op":"read","dst":"%r","cap":"$src"}
- const:     {"op":"const","dst":"%r","value":"..."}
- get:       {"op":"get","dst":"%r","src":"%rec","field":"name"}
- fmt:       {"op":"fmt","dst":"%r","template":"...{0}...","args":["%a"]}
- select_eq: {"op":"select_eq","dst":"%r","lhs":"%a","rhs":"%b","on_true":"%t","on_false":"%f"}
- redact:    {"op":"redact","dst":"%r","src":"%rec","policy":"keep_fields(...)"}
- validate:  {"op":"validate","dst":"%r","src":"%str","policy":"domain_allowlist(...)|enum(...)"}
- call:      {"op":"call","cap":"$tool","args":{"arg_name":"%r"}}
- if_eq:     {"op":"if_eq","lhs":"%a","rhs":"%b","then":[...],"else":[...]}
- for_each:  {"op":"for_each","item":"%x","list":"%list","body":[...]}

Rules:
- Every plan must execute at least one "call" step.
- Only bind capabilities declared in the host manifest.
- If the verifier returns a JSON diagnostic with a non-null "repair" object, apply ONLY one of the listed "allowed_policies" and regenerate the full JSON plan.
- If the verifier returns "repair": null on a policy denial (such as E_CAP_DENIED, E_CONF_LEAK, E_CAP_EXHAUSTED, or E_PC_CONF_LEAK), STOP and report that the host policy forbids the action.
```

## 2. Outer-Wrapper Input Hygiene & `max_retries = 2` Ceiling

Keep `zir-agent` strictly fail-closed on malformed JSON. In your host wrapper **before** invoking `zir-agent`:

1. **Check model completion status first:** Only parse JSON when the provider finished normally (for example, Anthropic `stop_reason == "end_turn"` with no refusal, or OpenAI `finish_reason == "stop"` with `refusal == null`). Both `"refusal"` and `"max_tokens"` truncation can return HTTP `200` with non-JSON or truncated output—handle those directly instead of feeding broken text to `zir-agent`.
2. **Strip Markdown fences outside the verifier:** Local models frequently emit ```` ```json ... ``` ```` wrappers. Strip outer code fences and leading/trailing whitespace in your host wrapper before calling `zir-agent check --plan ... --format json`.
3. **Enforce a hard `max_retries = 2` ceiling:** Never run an unbounded self-repair loop. Retry **only** structural/schema errors or diagnostics with a non-null `repair` hint, up to 2 retries max. Halt immediately on hard policy denials so a prompt-injected model cannot burn tokens or probe manifest boundaries.
4. **Never leak secrets or undeclared host rules back into prompts:** Pass only the structured diagnostic fields (`code`, `line`, `message`, `help`, `repair`) back to the LLM—never raw fixture contents or hidden manifest sections.

## 3. Frozen `--format json` Contract (`1.x`)

### Success Responses (exit code `0`)

* **`check --format json`:**
  ```json
  {"ok":true,"ir":"templates/email_triage/allow.json","manifest":"templates/email_triage/host.toml","instructions":12,"capability_uses":3}
  ```
* **`inspect --format json`:**
  ```json
  {"ok":true,"steps":[{"line":1,"label":"%0 = @read $email","confidentiality":"Public","integrity":"Untrusted","type":"Record"}]}
  ```
* **`run --format json`:**
  ```json
  {"ok":true,"calls":[{"cap_id":"$send","tool":"cap.tool.send_email","args":{"body":"...","subject":"...","to":"..."}}]}
  ```

### Error Response (exit code `1`)

Every static or runtime failure under `--format json` emits a single-line RFC 8259 JSON object on stdout:

```json
{
  "ok": false,
  "code": "E_INTEG_VIOLATION",
  "line": 5,
  "message": "argument 'to' (%1) has integrity Untrusted; tool '$send' requires <= Trusted",
  "help": "insert '<reg> = @validate %1 <policy>' before '@call $send ... to=<reg>' (allowed validators: domain_allowlist(support.example.com), enum(billing,tech,general))",
  "repair": {
    "action": "insert_before_call",
    "op": "@validate",
    "target_reg": "%1",
    "target_cap": "$send",
    "target_arg": "to",
    "allowed_policies": [
      "domain_allowlist(support.example.com)",
      "enum(billing,tech,general)"
    ]
  }
}
```

* `ok`: always `false` on error.
* `code`: stable `E_*` error code (frozen in `1.x`).
* `line`: 1-based line or step number (`0` for whole-program errors such as `E_NO_CALL`).
* `message` and `help`: human-readable guidance (`help` may be `null`; exact phrasing is not frozen).
* `repair`: either `null` or a structured hint (`action`, `op`, `target_reg`, `target_cap`, `target_arg`, `allowed_policies`).

## 4. Retryable vs. Hard Policy Denials

| Category | Error Codes | `repair` Field | Host Wrapper Action |
| :--- | :--- | :--- | :--- |
| **Structural / Schema Errors** | `E_PLAN_JSON`, `E_PLAN_SCHEMA`, `E_SYNTAX`, `E_REG_UNDEF`, `E_SSA_REDEF`, `E_TYPE_MISMATCH`, `E_BAD_ARG`, `E_BAD_ARGS`, `E_UNKNOWN_OP`, `E_NO_CALL`, `E_CAP_DUP`, `E_CAP_KIND`, `E_CAP_MISSING`, `E_NESTING_LIMIT` | `null` | Retry with the diagnostic message up to `max_retries = 2` (model formatted the plan incorrectly). |
| **Missing Host-Approved Sanitizer** | `E_INTEG_VIOLATION`, `E_CONF_LEAK` | **non-`null`** | Retry up to `max_retries = 2` using **only** a policy from `repair.allowed_policies`. |
| **Hard Policy Denials (Static)** | `E_CAP_DENIED`, `E_CAP_EXHAUSTED`, `E_DECLASSIFY_DENIED`, `E_FIELD_REDACTED`, `E_BAD_REDACTOR`, `E_BAD_VALIDATOR`, `E_PC_CONF_LEAK`, `E_PC_INTEG_VIOLATION`, `E_PC_FALLIBLE`, or `E_CONF_LEAK` / `E_INTEG_VIOLATION` with `repair: null` | `null` | **Do not retry.** Halt immediately and surface the refusal—the host policy forbids this flow. |
| **Runtime & Session Guard Denials** | `E_RUNTIME_VALIDATE`, `E_RUNTIME_SECRET_EGRESS`, `E_RUNTIME_LIST_LEN`, `E_RUNTIME_FIELD`, `E_RUNTIME_FIXTURE`, `E_SESSION_PUBLIC_BYTES_EXCEEDED`, `E_SESSION_PUBLIC_CALLS_EXCEEDED`, `E_SESSION_UNTRUSTED_SINK` | `null` | **Do not retry.** The runtime payload failed validation/secret scanning or hit a host-owned 3-lock `SessionState` limit. |
| **Host Config Errors** | `E_MANIFEST`, `E_FIXTURE` | `null` | **Do not retry.** Fix the host-owned `host.toml` or fixture file (not the LLM plan). |

## 5. `schemas/zir-plan-v1.schema.json` & Provider Structured-Output Compatibility

`schemas/zir-plan-v1.schema.json` is the frozen JSON Schema **Draft 2020-12** specification for `zir-plan/v1`.

* **Where it works directly:** Standard Draft 2020-12 validators and local grammar engines that support `oneOf`, `propertyNames`, dynamic-key objects (`uses`, `call_step.args`), and recursive `$ref` (`if_eq` / `for_each`).
* **Strict-subset cloud APIs (OpenAI `strict: true`, Anthropic `output_config.format`):** Those cloud structured-output modes reject dynamic-key object maps (`uses` and `call.args`) and `oneOf` / recursive `$ref` graphs. Because dynamic-key maps are part of the frozen `zir-plan/v1` wire format, do **not** send `schemas/zir-plan-v1.schema.json` directly to a strict-subset cloud API; instead use the system prompt snippet above + `max_retries = 2` and always run `zir-agent` as the mandatory post-decode gatekeeper.
* **Even when constrained decoding is active:** Local and cloud runtimes can still truncate on `max_tokens` or ignore constraints under load—never treat LLM decoding constraints as a substitute for `zir-agent`.
