# Roles (admin / editor / member)

Facet OSS uses three workspace roles. Higher roles include the privileges below them for navigation, but API checks are explicit.

| Role | Purpose |
| --- | --- |
| **admin** | Own the workspace: link Postgres, apply native RLS, AI governance, audit, invite any role |
| **editor** | Day-2 governance after setup: catalog, people (members only), tighten data permissions, review access requests |
| **member** | Consume governed access: query via MCP under policy, read Data & Permissions, raise access requests |

## Admin-only surfaces

- Database connection / native apply
- AI Governance
- Audit & Activity
- Creating editors or admins

## Editor

- Invite **members** only
- Catalog documentation
- Data & Permissions: can tighten relative to the admin baseline; can reset their own tightenings back to that baseline
- Review and decide access requests

## Member

- Read-only Data & Permissions (sees current grants + pending requests)
- Create access requests for tables/columns they need
- Receive notifications when a request is approved or denied
- Cannot open admin-only pages or decide requests

## Invites (no SMTP)

OSS has no mailer. Creating a person returns a **temporary password** to share out of band.
On first sign-in the user must set a new password (`/change-password`) before any other API or UI
action is allowed.

## Notifications

| Event | Who is notified |
| --- | --- |
| Access request raised | All workspace admins and editors |
| Access request decided | The requester |

See also: [Access requests](./access-requests.md) and the persona quickstarts under `docs/quickstarts/`.
