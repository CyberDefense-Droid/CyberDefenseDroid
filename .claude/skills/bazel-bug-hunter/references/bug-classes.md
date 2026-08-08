# Bug classes — detail, precedent, and the guard to audit

Read the class you're about to hunt. Each entry gives the default feature abused,
the threat model (who the attacker is and what a victim does to trigger it), the
precise guard to audit, real precedent, and what makes it clear the High/Crit
bar. Pair with `search-recipes.md` for the queries.

Severity bar (repeat): keep only RCE, sandbox escape, arbitrary out-of-root
file write/read, integrity/checksum bypass leading to code exec, cache/action
poisoning, and credential exfiltration. Everything else is out of scope.

---

## 1. Archive extraction — path traversal / zip-slip / symlink escape

**Default feature.** `http_archive` (and `new_git_repository`, `http_jar`, and
ruleset fetchers) download an archive and extract it during `bazel build`. No
flag required.

**Threat model.** Attacker controls archive *content*: they host the archive, or
they compromise a mirror, or (bzmod) publish a module in a registry. The victim
runs `bazel build //...` on a project that depends on it. Extraction happens
before any BUILD logic runs.

**Guard to audit.** Extraction maps each archive entry name to
`destDir.getRelative(entryName)`. The guard must (a) canonicalize/normalize the
resulting path, (b) re-check that it is still contained within `destDir` *after*
`..` collapse, and (c) for a symlink entry, validate that the link **target**
(resolved) stays within `destDir` before creating the link. Common failures:
containment checked with a string `startsWith` on the raw name; check performed
before normalization; symlink target unchecked; `strip_prefix` applied in a way
that re-opens traversal.

**Precedent.** Zip-slip is a whole vulnerability family; Bazel has had symlink /
archive-handling issues historically (e.g. `new_http_archive` symlink reporting,
issue #2656). A traversal here writes files outside the repo root during fetch —
dropping a `.bazelrc`, a git hook, or overwriting a `BUILD` file is code
execution on the next build.

**Why Critical.** Arbitrary file write on the victim's machine from merely
depending on / building an attacker-influenced archive, no non-default flags.

---

## 2. Download integrity bypass

**Default feature.** `repository_ctx.download`, `download_and_extract`, and
`http_archive` accept `sha256` / `integrity`, but they are frequently optional in
practice, and the pipeline downloads-then-verifies.

**Threat model.** MITM on the download, or a compromised mirror/CDN/registry
serving different bytes than the maintainer intended. If no checksum is enforced,
or verification happens after extraction, the attacker's archive is trusted.

**Guard to audit.** Where is `Checksum` compared, relative to where the file is
written and extracted? Is an absent checksum rejected, warned, or silently
allowed on a plain `http_archive`? Does the mirror / `downloader_config` path get
the same verification? Is `canonical_id` doing anything security-relevant or just
caching? A verify-after-extract or optional-checksum path is the bug.

**Why High/Critical.** Turns a network-position or mirror compromise into code
execution (feeds class 1). Downgrade to High if it requires MITM; Critical if a
default-configured registry/mirror path accepts unverified content.

---

## 3. Credential / secret exfiltration on redirect

**Default feature.** Bazel attaches `Authorization` headers, `.netrc`
credentials, and credential-helper tokens to downloads so private artifacts fetch
transparently.

**Threat model.** A fetched URL (possibly attacker-controlled, or a legit URL
whose server is compromised) responds with a 30x redirect to an
attacker-controlled host. If Bazel re-sends the auth header / netrc creds to the
new host, the attacker harvests the victim's registry token or repo credentials.

**Guard to audit.** In the downloader's redirect handling: are `Authorization`
and other sensitive headers stripped when the redirect target's host (or scheme)
differs from the original? For credential helpers: is the `uri` passed to the
helper derived from a redirect the attacker controls, causing the helper to mint
a token for the wrong host?

**Why High/Critical.** Direct secret exfiltration to an attacker host. Critical
if it yields a token with write access to the victim's source or artifact store.

---

## 4. Remote cache / action-result poisoning

**Default feature.** With `--remote_cache` / `--remote_executor` (extremely
common in real orgs; the RBE/cache path is a first-class shipped feature), Bazel
trusts the `ActionResult` and output digests returned for an action's digest.

**Threat model.** An attacker with *write* access to a shared cache (a
lower-privileged teammate, a compromised CI runner, a misconfigured public cache)
poisons the entry for a high-value action — e.g. compiling `protoc` or a release
binary. Every consumer that gets a cache hit downloads and runs the attacker's
output. Bazel does not, by default, authenticate the *writer* of a cache entry.

**Guard to audit.** Two things: (a) path containment — are `OutputFile`,
`OutputSymlink`, and `OutputDirectory` paths/targets from a cache-returned
`ActionResult` validated to stay inside the output/exec root before being
materialized (a `..` path or absolute symlink target = arbitrary write); and (b)
trust — is there any authentication that the entry was produced by a trusted
builder, or is any digest-matching entry accepted?

**Why Critical.** Cache poisoning → RCE fan-out across every consumer. This is the
"trusts ActionResult from the cache" class flagged publicly for Bazel.

---

## 5. Sandbox escape

**Default feature.** On Linux, `linux-sandbox` (namespaces) and the
symlink-tree/`sandboxfs` sandbox isolate action execution by default for many
strategies.

**Threat model.** A malicious action (a build rule, a genrule, a compiler plugin,
a dependency's build step) tries to read or write host paths outside its declared
inputs/outputs.

**Guard to audit.** Native (`src/main/tools/linux-sandbox*.cc`,
`process-wrapper*.cc`): writable-path setup, `/proc` and tmpfs mounts,
`pivot_root`/`chroot` correctness, bind-mount of host dirs. Java
(`sandbox/`): the input symlink tree — if a declared input is itself a symlink,
can a write through it land on a host path? TOCTOU between building the tree and
running the action.

**Why High/Critical.** Escape means an untrusted build step reads secrets or
writes host files outside the sandbox — full compromise of the build host.

---

## 6. Persistent worker protocol injection

**Default feature.** Persistent workers (JavaBuilder, Kotlin, Scala, etc.) are
default `--strategy=worker`. A long-lived subprocess serves many `WorkRequest`s,
optionally multiplexed.

**Threat model.** Attacker influences worker input (source paths, flags,
`@argfile` contents) for one action and tries to affect another action sharing
the worker, or triggers unsafe handling in the shared process.

**Guard to audit.** `WorkerProtocol` parsing (proto/JSON `parseFrom` /
`parseDelimited`), and multiplex demux by `requestId` — can one request's
response be routed to, or read state from, another? Unvalidated paths inside a
WorkRequest; deserialization of attacker-influenced fields.

**Why High.** Cross-action contamination or code exec in a process that handles
many targets' inputs. Confirm it doesn't require an already-malicious rule with
equivalent power (which would fail the bar).

---

## 7. Runfiles / symlink-tree & manifest injection

**Default feature.** Building/running a target materializes a runfiles tree from a
manifest (symlinks) so binaries find their data deps.

**Guard to audit.** Manifest parsing and symlink-tree creation: is a manifest
entry's path or target validated for containment/escaping before the symlink is
created? An entry with a `..` path or an escaping target = write/redirect outside
the runfiles root. Watch the manifest escaping/quoting logic for injection of
extra entries.

**Why High.** Arbitrary symlink placement / file overwrite at build or run time.

---

## 8. `.bazelrc` auto-load & `--workspace_status_command`

**Default feature.** Bazel auto-discovers rc files (system, workspace
`.bazelrc`, `.bazelrc` next to the binary, `try-import`) and evaluates them on
every invocation. `--workspace_status_command` and certain rc-settable options
run subprocesses.

**Threat model.** The repository you just cloned ships a `.bazelrc` (or a path
Bazel imports) that sets flags causing a command to execute on a plain
`bazel build` — clone-and-build code execution. Also relevant: any rc option that
takes a command/path and runs it.

**Guard to audit.** Exactly which rc files are read from *checked-out, repo-local*
paths (attacker-controlled) versus user/system paths, and which options can cause
process execution without an explicit user flag. Map the real default set — this
is often assumed safe and isn't fully.

**Why High/Critical.** If a workspace-local rc can cause execution on default
build, cloning any repo is code exec. Critical if truly no flag/consent is
needed.

---

## Bonus (project-CI scope, not the build tool): GitHub Actions injection

If the user's scope is the Bazel *project's* repositories rather than the build
tool binary, the CI is a proven High/Crit surface.

**Precedent.** Cycode (2024) found a command-injection in a Bazel dependent
GitHub Action (`cherry-picker.yml` path), exploitable to exfiltrate
`GITHUB_TOKEN` with read/write repo perms — a supply-chain path to backdooring
Bazel releases. Fixed by Google in ~7 days.

**Guard to audit.** `.github/workflows/*.yml` and any composite/custom actions
they call: untrusted inputs (`issue.title`, `pr.body`, `comment`, branch names)
interpolated into `run:` blocks or `${{ }}` in a `script`; `pull_request_target`
with checkout of PR head + secrets; over-broad `permissions:`; unpinned
third-party actions.

**Why High/Critical.** Token/secret exfil or code injection into the release
pipeline of a dependency used by Kubernetes, Angular, and thousands of others.
