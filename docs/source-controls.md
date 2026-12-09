# Source configuration checks

The local scan reads files in the worktree at Git-indexed paths. It does not run target code or configuration.

Findings give a rule ID, repository-relative path and line, and a fixed description. They do not include source excerpts.

`SOURCE_DECLARED` identifies evidence from files. It does not prove a deployed configuration, listener, or reachable port.

## Rules

| Rule | Source evidence | Risk |
|---|---|---|
| F04 | A GitHub Actions workflow declares `pull_request_target`. | A privileged trigger can run with repository credentials. |
| F04-ACTION-PIN | An external action or reusable workflow lacks a full commit SHA. An external Docker action lacks a SHA-256 digest. | Mutable references can change the code that CI runs. |
| F04-PERMISSIONS | A workflow or job declares `write-all` or writes to a selected high-impact scope. | A compromised workflow can modify repository assets or request identity tokens. |
| F04-RUN-INPUT | A step directly interpolates a selected GitHub Actions context in `run`. | Input can change the shell program before the shell parses it. |
| F06 | An external Docker base lacks a valid SHA-256 digest. | A registry tag can resolve to a different image. |
| C07-PRIVILEGED | A Compose service or Kubernetes container declares privilege. | The container has fewer isolation controls. |
| C07-HOST-NETWORK | A Compose service or Kubernetes pod declares host networking. | The workload shares the host network namespace. |
| G03-HOST-MOUNT | A Compose service declares a bind mount or a Kubernetes pod declares a `hostPath` volume. | The workload can access host resources. |
| G08-DEBUG-PORT | A Compose or Kubernetes declaration publishes a potential debug port. | A debug service can expose process controls or internal data if it is reachable. |
| F09-KUBE-SECRET | A Kubernetes Secret declares a literal `data` or `stringData` value. | Anyone who can read the manifest (base64 is not encryption) can recover the credential. The value is never reported. |

Local GitHub actions and reusable workflows are outside the pinning rule. SHA and digest checks verify syntax only.

The permission rule checks `actions`, `contents`, `deployments`, `id-token`, `packages`, and `pull-requests` write access. It cannot resolve repository defaults.

The shell rule checks direct expressions that reference `inputs`, `github.event`, `github.head_ref`, `github.ref`, or `github.ref_name`.
It cannot trace data through outputs, environment variables, commands, or other files.

Docker checks handle continuations and simple heredocs. `scratch` and references to earlier local stages are N/A. Dynamic image references are UNKNOWN.

## Configuration limits

- The scan checks `.github/workflows/*.yml` and `.github/workflows/*.yaml`.
- Compose candidates include `compose*.yaml` and `docker-compose*.yml` with a dot or hyphen before a suffix. Both YAML extensions are supported.
- The scan screens other YAML files for standard Kubernetes workloads, Services, and List items. It does not render Helm, Kustomize, or other templates.
- The scan uses common block syntax and single-line inline collections. It does not validate the full YAML specification or deployment schemas.
- Unsupported constructs such as YAML aliases, tags, and multiline inline collections can mark a document UNKNOWN. Other documents remain eligible.
- Compose checks short bind mounts with literal host paths and long mounts with `type: bind`. Named volumes and target-only mounts are excluded.
- Debug indicators include ports `2345`, `5005`, `5678`, `5858`, `8787`, `9222`, `9229`, `40000` and selected debug port names.
- Compose debug checks cover `ports`, including short and long forms. They exclude `expose` and literal loopback bindings.
- Kubernetes debug checks cover `hostPort`, host-network container ports, NodePort, LoadBalancer, and Services with declared external IPs.
- A loopback `hostIP` suppresses the Kubernetes `hostPort` check. The host-network rule still applies.
- Each configuration or static analysis pass can read up to 500 candidate files, 256 KiB per file, and 8 MiB per repository.
- The existing scan caps indexed paths at 10,000 and findings at 120 per repository. Missing evidence or a reached limit yields UNKNOWN coverage.

The fixture suite prints the false-positive rate across negative rule/file pairs. This measurement does not estimate results on other repositories.

## Optional Python static application security testing

Add `--source-sast` to the local scan command to enable static application security testing (SAST).

Use the bundled adapter from an approved Witch Dog release or commit. The report records engine `witchdog-python-ast/1` and rule set `1`.

The adapter uses the Python standard library abstract syntax tree parser in Python 3.11 grammar mode. It does not launch an external tool.

The local rule set is in `tools/source_sast.py`. The scan does not download rule sets or dependencies.

| Rule | Source evidence |
|---|---|
| D09-PY-PICKLE | A call to `pickle.load` or `pickle.loads` through a direct import or import alias. |
| D09-PY-YAML | A call to `yaml.unsafe_load` or `yaml.unsafe_load_all` through a direct import or import alias. |

These rules flag calls for review. They do not determine input trust, account for shadowed names, or trace calls through other modules.

The `source_sast` coverage record is UNKNOWN when the adapter is disabled or unavailable, or the scan cannot complete.
The adapter does not cover other languages.
