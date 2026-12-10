# Changelog

All notable changes to this project are documented in this file.

## 0.1.0 - 2026-12-04

### Added

- Policy engine with deny-by-default exposures, masks, and row filters
- Native Postgres RLS compiler (`FORCE ROW LEVEL SECURITY`, roles, grants)
- MCP + REST gateway for Claude Code, Cursor, and other MCP clients
- Local control plane (Next.js) with admin / editor / member roles
- Access requests + in-app notifications for members and reviewers
- Bypass corpus and integration tests for policy / RLS regressions
- Docker Compose, Dockerfile, and Helm starter under `deploy/`

### Security

- Authenticated control plane and gateway (no anonymous admin fallback)
- CORS allow-list via `FACET_CORS_ORIGINS` (localhost defaults)
- Random temporary passwords on people invite
