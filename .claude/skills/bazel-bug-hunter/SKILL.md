---
name: bazel-bug-hunter
description: >-
  Hunt High and Critical severity vulnerabilities in the Bazel build system
  (bazelbuild/bazel) and its rulesets by treating Bazel's own default,
  out-of-the-box features — repository rules, archive extraction, persistent
  workers, credential helpers, the remote cache/execution protocol, symlink
  trees, and .bazelrc auto-loading — as attack primitives. Use this whenever the
  user wants to do security research, bug hunting, vulnerability discovery, code
  review for security, threat modeling, or attack-surface recon on Bazel, Blaze,
  Starlark, WORKSPACE/MODULE.bazel, bzlmod, http_archive, rules_*, remote build
  execution (RBE), BuildBuddy/Buildbarn caches, or any Bazel-based build
  pipeline — even if they only say "find bugs in Bazel" or name a specific
  component. Prioritizes only High/Critical findings (RCE, sandbox escape, cache
  poisoning, path traversal, integrity/checksum bypass, credential exfiltration)
  and produces a triaged report plus, on request, an executable proof-of-concept.
---

# Bazel Bug Hunter

## Purpose and mindset

Bazel is a giant trusted-input-turned-untrusted-input machine. A developer runs
`bazel build //...` and Bazel will, entirely by design and with no extra flags:
download archives over the network, extract them to disk, run downloaded shell
snippets, spawn persistent worker subprocesses, follow symlinks it created, read
`.bazelrc` files it discovers, hand credentials to hosts, and trust digests
returned by a remote cache. **Every one of those default behaviors is an attack
primitive.** The interesting bugs are not exotic — they live in the boring,
shipped-by-default code path that everybody assumes is safe because "it's just a
build tool."

This is why the brief is *out-of-the-box methods only*: you are not looking for
a bug that needs a weird experimental flag nobody enables. You are looking for
the vulnerability that fires when a victim clones a repo and builds it, or points
their build at a cache they don't fully control. That is what makes a finding
High/Critical instead of a curiosity.

**Only hunt High and Critical.** Discard anything that isn't one of:
Remote Code Execution, sandbox escape, arbitrary file write/read outside the
build root, integrity/checksum bypass enabling code execution, cache/action
result poisoning, or credential/secret exfiltration to an attacker-controlled
host. If a finding requires a non-default flag, local attacker with existing
code-exec, or only causes a crash/DoS, note it briefly and move on — it does not
meet the bar. Severity discipline is the whole point; a report full of Lows is
worse than a report with one real Critical.

## Where to get the code

Work against the real source. If the Bazel source isn't already in the working
directory, get it before hunting:

```bash
git clone --depth 1 https://github.com/bazelbuild/bazel.git
# rulesets are separate, often higher-yield, repos:
#   bazelbuild/rules_python, rules_go, rules_docker/rules_oci,
#   bazel-contrib/rules_*, and the bzlmod registry (bazelbuild/bazel-central-registry)
```

The highest-value Java lives under
`src/main/java/com/google/devtools/build/lib/`. Within it, focus on
`bazel/repository/` (fetch + extraction), `remote/` (cache/RBE),
`sandbox/`, `runtime/` (credential + startup handling), and
`authandtls/`. Native sandbox helpers are in `src/main/tools/`
(`linux-sandbox*.cc`, `process-wrapper*.cc`).

## The hunt loop

1. **Pick a bug class** from the taxonomy below (or from `references/bug-classes.md`
   for the full detail). Start with the class whose sink is reachable from a
   default `bazel build` with attacker-controlled repo/cache/archive content.
2. **Locate the sinks** with the ripgrep recipes. You are searching for the place
   where attacker-controlled bytes reach a dangerous operation (write path,
   `exec`, symlink create, digest trust) *without* a validating check in between.
3. **Trace back to the source.** Confirm the tainted value actually comes from
   something an attacker controls in the default threat model (archive entry
   name, cache response, redirect Location header, worker response, `.bazelrc`
   on a checked-out path). A sink with only trusted input is not a bug.
4. **Prove the missing check.** The bug *is* the absent or bypassable guard —
   e.g. extraction that concatenates an entry name onto the dest dir without
   canonicalizing and re-checking containment; a download whose `sha256` is
   optional; an auth header that survives a cross-origin redirect. Read the guard
   and show precisely why it fails to hold.
5. **Rate it.** Map to the severity bar above. Keep only High/Critical.
6. **Report**, and if asked, **write a runnable PoC** (see PoC section).

Do not spray the report with maybes. One traced, guard-level-proven Critical is
the deliverable; five pattern-matches are noise.

## Bug-class taxonomy (High/Crit only)

Each class below names the default feature it abuses, the sink to find, and the
attacker's entry point. Full recipes, real-CVE precedents, and the exact guard to
audit are in **`references/bug-classes.md`** — read it when you start on a class.
The concrete ripgrep patterns are in **`references/search-recipes.md`** — read it
before searching so you don't reinvent the queries.

1. **Archive extraction: path traversal / zip-slip / symlink escape.**
   `http_archive` extracts tar/zip/jar by default. Sink: the code that maps an
   archive *entry name* to an on-disk path in the `repository/` decompressor.
   Attacker controls the entry name (`../../`, absolute path, or a symlink entry
   whose target escapes). Escape = arbitrary file write during fetch = RCE via
   `.bazelrc`, `BUILD`, or a git hook. This is the single highest-yield class.

2. **Download integrity bypass.** `repository_ctx.download` / `download_and_extract`
   and `http_archive` accept content whose `sha256`/`integrity` may be missing,
   empty, or only checked after use. Sink: the fetch path where the checksum
   comparison is optional or the file is written/extracted before verification.
   Attacker = MITM or a compromised mirror/registry → serves malicious archive →
   RCE. Pair with class 1.

3. **Credential / secret exfiltration on redirect.** Bazel attaches auth headers,
   netrc creds, or credential-helper tokens to downloads. Sink: HTTP redirect
   handling that re-sends `Authorization`/cookies to a *different* host, and
   credential-helper invocation whose URI is attacker-influenced. Attacker =
   malicious redirect from a fetched URL → steals the victim's registry/token.

4. **Remote cache / action-result poisoning.** Bazel trusts `ActionResult` and
   output digests from the remote cache/executor. Sink: the code that accepts
   cached outputs, output symlinks, or digests without validating path
   containment or that the writer was authorized. Attacker with write access to a
   shared cache overwrites the action result for a critical binary → RCE on every
   consumer. Also: output paths in `ActionResult` that traverse outside the
   output tree.

5. **Sandbox escape.** `linux-sandbox` / `process-wrapper` and the symlink-tree
   sandbox are the default execution isolation. Sink: symlink handling inside the
   sandbox tree, writable-path setup, `/proc` or tmpfs mount logic, and TOCTOU
   between building the tree and running the action. Escape = an action reads or
   writes host paths outside its declared inputs/outputs.

6. **Persistent worker protocol injection.** Workers are default for many rules
   (Java, Kotlin, Scala). Sink: the WorkRequest/WorkResponse
   protobuf/JSON parsing and the multiplexed-worker request routing. Attacker who
   can influence worker input crosses request boundaries or triggers unsafe
   deserialization / path handling in the shared worker process.

7. **Runfiles / symlink-tree & manifest injection.** Sink: runfiles manifest
   parsing and symlink-tree creation where a manifest entry's path or target is
   attacker-controlled → symlink escape or overwrite outside the runfiles root.

8. **`.bazelrc` / startup auto-loading & `--workspace_status_command`.** Bazel
   auto-discovers and executes config from checked-out paths. Sink: where a repo
   path can inject rc content or a status command that runs on plain `bazel build`.
   Attacker = the repo you cloned. This is the classic "clone-and-build = code
   exec" primitive; verify what actually runs without flags.

Supply-chain/CI (GitHub Actions workflow injection in `.github/workflows/`) is a
real High/Crit class for the Bazel *project repos* (precedent: the Cycode
command-injection finding). If the user's scope includes the repo's CI rather
than the build tool, see the CI section of `references/bug-classes.md`.

## Reporting format

Produce one section per confirmed High/Critical finding, most severe first:

```
## [CRITICAL|HIGH] <short title>
- **Bug class:** <taxonomy #>
- **Component / file:** path:line
- **Default-reachable:** yes/no — the exact command a victim runs to trigger it
- **Attacker control:** what the attacker supplies and how they deliver it
- **The missing/bypassed guard:** quote the code and explain why it fails
- **Impact:** RCE / sandbox escape / arbitrary write / cred theft — concretely
- **Severity rationale:** why this clears the High/Crit bar
- **PoC:** path to runnable PoC, or "on request"
```

If nothing clears the bar, say so plainly and list the surfaces you cleared —
a credible negative result beats invented findings. Never fabricate a line number
or a guard; if you didn't read it, don't cite it.

## Proof of concept

When asked for a PoC, make it *real and runnable*, matching the repo's existing
style (see `poc_orbax_path_traversal_execution.py` in this repo: numbered steps,
colored logging, builds a genuine artifact, demonstrates the escape, verifies the
out-of-bounds effect, cleans up). A PoC for a Bazel bug typically:

- constructs a malicious archive / cache response / worker input in a temp dir,
- points a minimal `WORKSPACE`/`MODULE.bazel` + `BUILD` at it,
- runs the real `bazel` fetch/build against it,
- checks for the concrete out-of-bounds effect (a file written outside the repo
  root, a command executed, a digest mismatch accepted), and
- prints a clear VULNERABLE / NOT-VULNERABLE verdict with evidence.

Keep it self-contained and safe: write only into temp dirs and a clearly-marked
canary path; never touch real system files, never exfiltrate to a real network
host. The PoC demonstrates the primitive; it does not weaponize it.

## Disclosure

Findings in Bazel go to Google's process (`security@bazel.build` /
`https://github.com/bazelbuild/bazel/security`). Keep PoCs constrained to local
canary targets. This skill is for authorized research and coordinated disclosure
on open-source software — hold to that.
