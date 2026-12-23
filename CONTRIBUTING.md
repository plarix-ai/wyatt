# Contributing

Wyatt is small on purpose. Open an issue before a large change.

```
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Tests run the real binary against the real kernel, with no mocks. Where an attack could fail for an unrelated reason, add a control run without Wyatt that succeeds. Use fake secrets and a temporary `HOME`, and send nothing off the machine.

A bug fix comes with a test that failed before it. A change to what is blocked or allowed also updates [docs/DESIGN.md](docs/DESIGN.md) and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

**Security holes:** follow [SECURITY.md](SECURITY.md). Do not put the details in a public issue.
