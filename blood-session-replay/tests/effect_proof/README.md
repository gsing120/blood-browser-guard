# Effect Proof Fixture (Stage 09)

Stage 09 populates this directory with a standalone negative compile-fail Blood package
(`package.blood` with `caps: []` + `src/bad_privacy.blood` attempting `std.sys.Fs.read_text`
and `std.sys.Net.listen` inside a pure core helper) proving that `blood check` statically
rejects ungranted host I/O inside `blood_replay_core`.
