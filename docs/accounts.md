# Accounts & passwords (OSS)

Facet OSS has **no SMTP**. Accounts are created in the control plane and credentials are shared out of band.

## Create a member

1. **People & Access → Create account**
2. Choose role + data groups
3. Facet shows a **temporary password** once - copy it and send it via a secure channel
4. The new user signs in with email + temporary password
5. They are forced to **Change password** before any other API/UI action

## Reset a password

Admins (and editors, for members only) can open a person → **Reset password**.
That issues a new temporary password and forces another change on next login.

Users change their own password at `/change-password` (also linked after a temp-password login).

## First admin (`FACET_ADMIN_*`)

On an **empty** app database (no users yet), Facet creates the first admin from:

| Variable | If unset | Purpose |
| --- | --- | --- |
| `FACET_ADMIN_EMAIL` | No account is created | First admin email |
| `FACET_ADMIN_PASSWORD` | No account is created | First admin password |

Rules:

- Both variables are required. If either is missing, Facet starts with no account
- Used **only on first boot** when the users table is empty
- Changing these env vars later does **not** update or recreate the admin
- To change the admin password after boot: sign in and use **Change password**, or have another admin **Reset password**
- Set strong values before any shared/Docker deploy (see Compose / `.env.example`)
