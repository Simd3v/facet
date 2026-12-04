## Summary

<!-- What does this PR change and why? -->

## Test plan

- [ ] `uv run pytest -q`
- [ ] `uv run ruff check core gateway server ext tests`
- [ ] If UI changed: `cd apps/control-plane && npm ci && npm run build`
- [ ] If policy / SQL related: added or updated `tests/bypass_corpus` case when applicable

## Security

- [ ] No secrets, credentials, or local DSNs included
- [ ] Auth / role checks considered for new endpoints
- [ ] Does **not** disclose an unfixed vulnerability (use private reporting instead)
