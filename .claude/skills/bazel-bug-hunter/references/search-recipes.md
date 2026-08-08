# Search recipes — locating High/Crit sinks in Bazel

Run these against a checkout of `bazelbuild/bazel` (Java under
`src/main/java/com/google/devtools/build/lib/`, native tools under
`src/main/tools/`). These are *starting points*: each recipe finds candidate
sinks; you still must trace taint to a default-reachable attacker source and
prove the guard is missing or bypassable. Prefer the Grep tool over shelling out.

Convention below: `rg` shown for portability; the Grep tool takes the same
regex. Search the whole tree unless a path is given.

## 1. Archive extraction (path traversal / zip-slip / symlink)

The decompressors live under
`src/main/java/com/google/devtools/build/lib/bazel/repository/`
(`DecompressorValue`, `TarFunction`, `ZipDecompressor`, `CompressedTarFunction`,
`decompressor/`).

```
# entry-name -> path construction (the sink)
rg -n "getRelativeString|getRelative\(|PathFragment\.create|entry\.getName|getNextEntry|getNextTarEntry" src/main/java/com/google/devtools/build/lib/bazel/repository
# symlink creation during extraction
rg -n "createSymbolicLink|isSymbolicLink|symlinkTo|LinkName|getLinkName" src/main/java/com/google/devtools/build/lib/bazel/repository
# the guard you must verify actually holds (containment / prefix strip)
rg -n "strip_prefix|stripPrefix|startsWith|normalize\(\)|\\.\\.|contains\\(\"\\.\\.\"\\)" src/main/java/com/google/devtools/build/lib/bazel/repository
```

What to confirm: is the entry name canonicalized *and re-checked for containment*
after joining onto the destination, and is a symlink entry's **target** validated
before the link is created? A `startsWith` check on the un-normalized path, or a
containment check that runs before `..` collapse, is the bug.

## 2. Download integrity bypass

```
# the download + checksum plumbing
rg -n "sha256|integrity|checksum|Checksum|verifyChecksum|getChecksum" src/main/java/com/google/devtools/build/lib/bazel/repository
# Starlark-facing download API
rg -n "download|download_and_extract|downloadAndExtract" src/main/java/com/google/devtools/build/lib/bazel/repository/starlark
# where "no checksum provided" is handled
rg -n "Optional<Checksum>|isPresent\\(\\)|allow_no_checksum|canonical_id|getCanonicalId" src/main/java/com/google/devtools/build/lib/bazel/repository
```

What to confirm: is the file written/extracted *before* the checksum is compared?
Is an empty/absent checksum silently accepted on a plain `http_archive`? Is the
mirror/`--experimental_downloader_config` path checked with the same rigor?

## 3. Credential / secret exfiltration on redirect

```
rg -n "Authorization|setRequestProperty|addHeader|Location|redirect|Redirect|followRedirect" src/main/java/com/google/devtools/build/lib/bazel/repository/downloader
rg -n "netrc|Netrc|credential|Credential|CredentialHelper|getAuthHeaders|refreshCredentials" src/main/java/com/google/devtools/build/lib/authandtls
```

What to confirm: on a 30x redirect to a **different host**, are `Authorization`
and netrc headers dropped? Is the credential-helper `uri` argument derived from
an attacker-controlled URL/redirect? Header re-attachment across origins is the
bug (CWE-notable class in fetchers).

## 4. Remote cache / action-result poisoning

```
rg -n "ActionResult|OutputFile|OutputSymlink|OutputDirectory|getDigest|verifyDigest|isDirectory" src/main/java/com/google/devtools/build/lib/remote
rg -n "getPath|PathFragment|containsUplevel|isAbsolute|\\.\\.|createSymbolicLink" src/main/java/com/google/devtools/build/lib/remote
rg -n "downloadOutputs|moveOutputs|OutputService|inject" src/main/java/com/google/devtools/build/lib/remote
```

What to confirm: are output paths / symlink targets in a cache-returned
`ActionResult` validated for containment inside the exec/output root before being
materialized? Does Bazel authenticate *who* wrote a cache entry, or trust any
entry matching the action digest? An output path with `..` or an absolute
symlink target that gets materialized is arbitrary write = RCE.

## 5. Sandbox escape

```
# native sandbox
rg -n "symlink|mount|pivot_root|chroot|bind|writable|/proc|tmpfs|MS_" src/main/tools
# Java symlink-tree sandbox setup
rg -n "SymlinkedSandbox|createSymlink|SandboxfsProcess|writableDirs|createDirectoryAndParents" src/main/java/com/google/devtools/build/lib/sandbox
```

What to confirm: TOCTOU between building the input symlink tree and executing;
whether a declared input that is itself a symlink can redirect a write; whether
writable paths / mounts leak host directories.

## 6. Persistent worker protocol

```
rg -n "WorkRequest|WorkResponse|WorkerProtocol|parseDelimited|parseFrom|readLine|requestId|multiplex|Multiplexer" src/main/java/com/google/devtools/build/lib/worker
```

What to confirm: request/response demux by `requestId` (can one request read
another's data?), unvalidated paths inside a WorkRequest, and any deserialization
of attacker-influenced worker input.

## 7. Runfiles / manifest injection

```
rg -n "Runfiles|MANIFEST|manifest|SymlinkTree|createSymlinkTree|SourceManifestAction|escape" src/main/java/com/google/devtools/build/lib/analysis
```

## 8. `.bazelrc` / startup auto-load & workspace_status_command

```
rg -n "bazelrc|\\.bazelrc|rc file|RcFile|import |try-import|BlazeOptionHandler" src/main/java/com/google/devtools/build/lib/runtime
rg -n "workspace_status_command|WorkspaceStatusAction|getWorkspaceStatus" src/main/java/com/google/devtools/build/lib
```

What to confirm: which rc files are auto-discovered from a *checked-out* path,
and what executes on a plain `bazel build` with no flags — that is the
clone-and-build code-exec primitive.

## Cross-cutting: find "the guard that isn't there"

The fastest way to a real bug is to grep the sink, then grep the *nearby* guard
and read whether it holds. Useful guard keywords to check the quality of:
`normalize`, `getCanonicalPath`, `toRealPath`, `containsUplevel`, `isAbsolute`,
`startsWith` (often used wrong — on strings, pre-normalization), `..`,
`checkState`, `Preconditions`. A sink with an adjacent guard that operates on the
wrong (un-normalized, pre-collapse, string-not-path) value is the highest-signal
pattern in this whole document.
