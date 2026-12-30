# Compile-Fail Effect Isolation Proof (Scaffold)

Stage 06 adds a self-contained negative test package here that declares `caps: []` (or a pure tool function with empty `needs {}`) and attempts to invoke `std.sys.Fs.read_text("/etc/hosts")`.

Stage 06 and Stage 07 verify that `blood check` **rejects** this fixture with a compile-time capability/effect error (`service_wiring` / capability ceiling), proving that tool effect isolation in `blood-mcp-guard` is enforced by the Blood compiler rather than merely documented in runtime metadata.
