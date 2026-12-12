# Local STDIO Process Isolation

[← GateZero README](../README.md) · [All docs](README.md)

A local MCP server is a process with your user's privileges. Opt-in `isolation` confines what it inherits and how long and loud it can run:

```yaml
servers:
  filesystem:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"]
    isolation:
      env_mode: strict            # only PATH/HOME/TEMP-class variables + declared credentials (minimal: the SDK's safe set)
      pass_env: [LANG]            # extra names; secret-looking names are refused
      allowed_cwd: /home/me/project
      max_output_bytes: 5242880   # one oversized frame or stderr line -> ISOLATION_LIMIT_EXCEEDED, process tree killed
      call_timeout_ms: 30000      # deadline per call -> ISOLATION_TIMEOUT, process tree killed
      os_sandbox: auto            # off | auto | required (bwrap on Linux, sandbox-exec on macOS)
      allow_network: false        # applies to the OS sandbox
```

- `cwd` must resolve (after symlinks) inside `allowed_cwd`, else `ISOLATION_CWD_VIOLATION` at startup.
- `os_sandbox: required` refuses to start without bubblewrap / sandbox-exec (`OS_SANDBOX_UNAVAILABLE`); `auto` runs unsandboxed and writes an `isolation_degraded` audit entry. The sandbox mounts the filesystem read-only except `allowed_cwd` and a private `/tmp`, with new PID/IPC/UTS (and, unless `allow_network`, network) namespaces.
- Every start writes a signed `process_isolation_applied` entry; runtime violations write `isolation_violation`. After a violation the server is stopped and every later call is denied (no silent restart).
- **Windows:** no OS sandbox is available, and libuv always re-adds a handful of variables Windows requires (`SYSTEMROOT`, `USERPROFILE`, `USERNAME`, …) even in strict mode. Env stripping, cwd confinement, output caps and deadlines still apply.
