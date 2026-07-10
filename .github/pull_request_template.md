## Summary

Describe the user-visible change and why it is needed.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo test --all-targets --all-features`
- [ ] I used only synthetic or redacted session data and credentials.
- [ ] I updated documentation for command, compatibility, or limitation changes.

## Safety notes

Describe any impact on hook behavior, local data collection, attribution
confidence, backup creation, or revert behavior. Write `None` if not applicable.
