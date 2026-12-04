# Access requests

Members cannot edit Data & Permissions. When they need more access, they raise a request; admins and editors decide it.

## Member flow

1. Open **Data & Permissions**
2. Choose the table (or column) and request a mode (`full`, `aggregate_only`, …)
3. Add a short reason
4. Wait for a notification when the request is approved or denied

Pending requests also appear in the Data & Permissions view so members can see what is already in flight.

## Reviewer flow (admin / editor)

1. Badge on **Access requests** in the nav and/or **Notifications** in the header
2. Open **Access requests**, review reason + requested mode
3. Approve (applies the grant within the reviewer’s authority) or deny with an optional note

Approvals by editors respect the admin baseline (they cannot grant above what admin policy allows). Approvals by admins can update the admin ceiling where applicable.

## API sketch

| Method | Path | Who |
| --- | --- | --- |
| `POST` | `/access-requests` | Authenticated user |
| `GET` | `/access-requests?status=pending` | Reviewers see all; members see their own |
| `POST` | `/access-requests/{id}/decide` | admin, editor |
| `GET` | `/notifications` | Authenticated user (own notifications only) |

All of these routes require a bearer session token.
