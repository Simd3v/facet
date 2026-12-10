"use client";
/**
 * Copyright 2026 Facet contributors
 * SPDX-License-Identifier: Apache-2.0
 */

import Link from "next/link";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Badge, Button, PageHeader } from "@facet/ui";
import { OverlayPortal } from "../../components/OverlayPortal";
import { Shell } from "../../components/Shell";
import { api } from "../../lib/api";
import { isAdmin as rolesIncludeAdmin } from "../../lib/roles";

type Person = {
  id: string;
  email: string;
  display_name?: string;
  roles: string[];
  groups: string[];
  must_change_password?: boolean;
};

type SubjectGroup = {
  id: string;
  label: string;
  shared_tables: number;
};

const WORKSPACE_ROLES = [
  {
    id: "member",
    label: "Member",
    hint: "Can use Facet within assigned data permissions.",
  },
  {
    id: "editor",
    label: "Editor",
    hint: "Can manage catalog and share data with groups.",
  },
  {
    id: "admin",
    label: "Admin",
    hint: "Full workspace control: people, database, and policies.",
  },
] as const;

function primaryRole(roles: string[]): string {
  if (roles.includes("admin")) return "Admin";
  if (roles.includes("editor")) return "Editor";
  return "Member";
}

function roleIdsFor(choice: string): string[] {
  if (choice === "admin") return ["admin", "editor", "member"];
  if (choice === "editor") return ["editor", "member"];
  return ["member"];
}

export default function PeoplePage() {
  const [people, setPeople] = useState<Person[]>([]);
  const [availableGroups, setAvailableGroups] = useState<SubjectGroup[]>([]);
  const [query, setQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState<string>("all");
  const [inviteOpen, setInviteOpen] = useState(false);
  const [groupOpen, setGroupOpen] = useState(false);
  const [editPerson, setEditPerson] = useState<Person | null>(null);
  const [editRole, setEditRole] = useState<"member" | "editor" | "admin">("member");
  const [editGroups, setEditGroups] = useState<string[]>([]);
  const [email, setEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"member" | "editor" | "admin">("member");
  const [selectedGroups, setSelectedGroups] = useState<string[]>([]);
  const [newGroup, setNewGroup] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [flash, setFlash] = useState<string | null>(null);
  const [inviteCred, setInviteCred] = useState<{
    email: string;
    temporary_password: string;
  } | null>(null);
  const [viewerIsAdmin, setViewerIsAdmin] = useState(false);

  const roleChoices = viewerIsAdmin
    ? WORKSPACE_ROLES
    : WORKSPACE_ROLES.filter((r) => r.id === "member");

  async function load() {
    const [peopleRes, subjectsRes, meRes] = await Promise.all([
      api<{ people: Person[] }>("/people"),
      api<{ groups: SubjectGroup[] }>("/access/subjects"),
      api<{ principal?: { roles?: string[] } }>("/me"),
    ]);
    setPeople(peopleRes.people || []);
    setAvailableGroups(subjectsRes.groups || []);
    setViewerIsAdmin(rolesIncludeAdmin(meRes.principal?.roles));
    setSelectedGroups((prev) =>
      prev.filter((g) => (subjectsRes.groups || []).some((x) => x.id === g)),
    );
  }

  useEffect(() => {
    load().catch((e) => setError(e instanceof Error ? e.message : "Failed to load"));
  }, []);

  function canEditPerson(p: Person): boolean {
    if (viewerIsAdmin) return true;
    return primaryRole(p.roles || []).toLowerCase() === "member";
  }

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return people.filter((p) => {
      const role = primaryRole(p.roles || []).toLowerCase();
      if (roleFilter !== "all" && role !== roleFilter) return false;
      if (!q) return true;
      return (
        (p.email || "").toLowerCase().includes(q) ||
        (p.display_name || "").toLowerCase().includes(q) ||
        (p.groups || []).some((g) => g.toLowerCase().includes(q))
      );
    });
  }, [people, query, roleFilter]);

  const memberCountByGroup = useMemo(() => {
    const map: Record<string, number> = {};
    for (const g of availableGroups) map[g.id] = 0;
    for (const p of people) {
      for (const g of p.groups || []) {
        map[g] = (map[g] || 0) + 1;
      }
    }
    return map;
  }, [people, availableGroups]);

  function openMember(p: Person) {
    if (!canEditPerson(p)) {
      setError("Editors can only manage members. Ask an admin to change editor or admin accounts.");
      return;
    }
    setEditPerson(p);
    const role = primaryRole(p.roles || []).toLowerCase() as "member" | "editor" | "admin";
    setEditRole(role === "admin" || role === "editor" ? role : "member");
    setEditGroups([...(p.groups || [])]);
    setError(null);
  }

  async function saveMember(e: FormEvent) {
    e.preventDefault();
    if (!editPerson) return;
    setBusy(true);
    setError(null);
    try {
      await api(`/people/${encodeURIComponent(editPerson.id)}`, {
        method: "PATCH",
        body: JSON.stringify({
          roles: roleIdsFor(editRole),
          groups: editGroups,
        }),
      });
      setFlash(`Updated ${editPerson.email}.`);
      setEditPerson(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update member");
    } finally {
      setBusy(false);
    }
  }

  async function resetPassword() {
    if (!editPerson) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api<{ email?: string; temporary_password: string }>(
        `/people/${encodeURIComponent(editPerson.id)}/reset-password`,
        { method: "POST" },
      );
      setEditPerson(null);
      setInviteCred({
        email: res.email || editPerson.email,
        temporary_password: res.temporary_password,
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reset password");
    } finally {
      setBusy(false);
    }
  }

  async function sendInvite(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setFlash(null);
    setBusy(true);
    try {
      const res = await api<{ user_id: string; temporary_password: string; message?: string }>(
        "/people/invite",
        {
          method: "POST",
          body: JSON.stringify({
            email,
            roles: roleIdsFor(inviteRole),
            groups: selectedGroups,
          }),
        },
      );
      setInviteCred({ email, temporary_password: res.temporary_password });
      setFlash(null);
      setEmail("");
      setInviteRole("member");
      setSelectedGroups([]);
      setInviteOpen(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invite failed");
    } finally {
      setBusy(false);
    }
  }

  async function createGroup(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await api<{ group: string }>("/access/groups", {
        method: "POST",
        body: JSON.stringify({ name: newGroup }),
      });
      setNewGroup("");
      setGroupOpen(false);
      setFlash(`Group “${res.group}” created. Configure its data under Data & Permissions.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create group");
    } finally {
      setBusy(false);
    }
  }

  async function deleteGroup(name: string) {
    setError(null);
    setBusy(true);
    try {
      await api(`/access/groups/${encodeURIComponent(name)}`, { method: "DELETE" });
      setFlash(`Group “${name}” deleted.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete group");
    } finally {
      setBusy(false);
    }
  }

  function toggleGroup(name: string) {
    setSelectedGroups((prev) =>
      prev.includes(name) ? prev.filter((g) => g !== name) : [...prev, name],
    );
  }

  return (
    <Shell>
      <PageHeader
        title="People & Access"
        subtitle={
          viewerIsAdmin
            ? "Manage workspace members, roles, and which data groups they belong to."
            : "Invite members and assign them to data groups. Only admins can create editors."
        }
        actions={
          <Button
            type="button"
            onClick={() => {
              setInviteRole("member");
              setInviteOpen(true);
            }}
          >
            Invite member
          </Button>
        }
      />

      <div className="people-stats muted">
        <strong>{people.length}</strong> active member{people.length === 1 ? "" : "s"}
        <span aria-hidden>·</span>
        <strong>{availableGroups.length}</strong> data access group
        {availableGroups.length === 1 ? "" : "s"}
      </div>

      {flash ? <p className="people-flash">{flash}</p> : null}
      {error && !inviteOpen && !groupOpen && !editPerson ? <p className="danger">{error}</p> : null}

      <section className="people-section panel">
        <header className="people-section-head">
          <div>
            <h2>Workspace members</h2>
            <p className="muted">
              <strong>Role</strong> = what they can do in Facet.{" "}
              <strong>Groups</strong> = which data they may query.
            </p>
          </div>
          <div className="people-toolbar">
            <input
              className="people-search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search members…"
              aria-label="Search members"
            />
            <select
              className="people-filter"
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value)}
              aria-label="Filter by role"
            >
              <option value="all">All roles</option>
              <option value="admin">Admin</option>
              <option value="editor">Editor</option>
              <option value="member">Member</option>
            </select>
          </div>
        </header>

        {filtered.length === 0 ? (
          <div className="people-empty">
            <p className="muted">
              {people.length === 0
                ? "No members yet. Invite someone to your workspace."
                : "No members match this search."}
            </p>
            {people.length === 0 ? (
              <Button type="button" onClick={() => setInviteOpen(true)}>
                Invite member
              </Button>
            ) : null}
          </div>
        ) : (
          <div className="table-wrap people-table-wrap">
            <table className="people-table">
              <thead>
                <tr>
                  <th>Member</th>
                  <th>Role</th>
                  <th>Data access groups</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((p) => (
                  <tr
                    key={p.id}
                    tabIndex={0}
                    className="people-row-clickable"
                    onClick={() => openMember(p)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        openMember(p);
                      }
                    }}
                  >
                    <td>
                      <div className="people-member">
                        <span className="people-avatar" aria-hidden>
                          {(p.email || "?").slice(0, 1).toUpperCase()}
                        </span>
                        <div>
                          <div className="people-member-email mono">{p.email}</div>
                          <div className="muted people-member-sub">
                            {p.roles?.includes("admin")
                              ? "Workspace administrator"
                              : p.display_name || p.id}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <Badge tone={p.roles?.includes("admin") ? "ok" : "neutral"}>
                        {primaryRole(p.roles || [])}
                      </Badge>
                    </td>
                    <td>
                      <div className="people-group-tags">
                        {(p.groups || []).length === 0 ? (
                          <span className="muted">No data groups</span>
                        ) : (
                          (p.groups || []).map((g) => (
                            <span key={g} className="people-tag mono">
                              {g}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td>
                      <span className="people-status">
                        <span className="people-status-dot" aria-hidden />
                        {p.must_change_password ? "Temp password" : "Active"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="people-section panel">
        <header className="people-section-head">
          <div>
            <h2>Data access groups</h2>
            <p className="muted">
              Groups define data scope only. Table and column rules live under Data &amp;
              Permissions.
            </p>
          </div>
          <div className="row">
            <Link href="/tables">
              <Button type="button" variant="ghost">
                Manage data permissions
              </Button>
            </Link>
            {viewerIsAdmin ? (
              <Button type="button" variant="ghost" onClick={() => setGroupOpen(true)}>
                New group
              </Button>
            ) : null}
          </div>
        </header>

        {availableGroups.length === 0 ? (
          <div className="people-empty">
            <p className="muted">
              {viewerIsAdmin
                ? "No groups yet. Create teams or functions, then share tables with them."
                : "No groups yet. Ask an admin to create data access groups."}
            </p>
            {viewerIsAdmin ? (
              <Button type="button" onClick={() => setGroupOpen(true)}>
                Create group
              </Button>
            ) : null}
          </div>
        ) : (
          <div className="people-group-grid">
            {availableGroups.map((g) => (
              <article key={g.id} className="people-group-card">
                <div className="people-group-card-top">
                  <h3 className="mono">{g.label}</h3>
                  {viewerIsAdmin ? (
                    <button
                      type="button"
                      className="people-group-delete"
                      disabled={busy}
                      onClick={() => deleteGroup(g.id)}
                    >
                      Delete
                    </button>
                  ) : null}
                </div>
                <p className="muted">
                  {memberCountByGroup[g.id] || 0} member
                  {(memberCountByGroup[g.id] || 0) === 1 ? "" : "s"}
                  <span aria-hidden> · </span>
                  {g.shared_tables} table{g.shared_tables === 1 ? "" : "s"} shared
                </p>
                <Link className="people-group-link" href={`/tables?group=${encodeURIComponent(g.id)}`}>
                  Configure data access →
                </Link>
              </article>
            ))}
          </div>
        )}
      </section>

      {editPerson ? (
        <OverlayPortal>
          <div
            className="overlay-backdrop overlay-backdrop--center"
            role="presentation"
            onClick={() => !busy && setEditPerson(null)}
          >
            <div
              className="overlay-panel"
              role="dialog"
              aria-modal="true"
              aria-labelledby="member-edit-title"
              onClick={(e) => e.stopPropagation()}
            >
              <header className="overlay-head">
                <div>
                  <h2 id="member-edit-title">Member access</h2>
                  <p className="muted mono">{editPerson.email}</p>
                </div>
                <button
                  type="button"
                  className="overlay-close"
                  onClick={() => setEditPerson(null)}
                  disabled={busy}
                >
                  Close
                </button>
              </header>
              <form className="overlay-body stack" onSubmit={saveMember}>
                <p className="muted" style={{ margin: 0 }}>
                  Status: <strong>Active</strong>
                  {editPerson.must_change_password ? (
                    <>
                      {" "}
                      · <strong>Must change temporary password</strong>
                    </>
                  ) : null}
                  . Role controls Facet actions; groups control data scope.
                </p>
                <fieldset className="people-role-field">
                  <legend>Workspace role</legend>
                  {!viewerIsAdmin ? (
                    <p className="muted people-field-hint">
                      Editors keep members as members. Only admins can promote to editor or admin.
                    </p>
                  ) : null}
                  <div className="people-role-list">
                    {roleChoices.map((r) => (
                      <label
                        key={r.id}
                        className={`people-role-option${editRole === r.id ? " active" : ""}`}
                      >
                        <input
                          type="radio"
                          name="edit-role"
                          checked={editRole === r.id}
                          onChange={() => setEditRole(r.id)}
                          disabled={!viewerIsAdmin && r.id !== "member"}
                        />
                        <span>
                          <strong>{r.label}</strong>
                          <span className="muted">{r.hint}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                </fieldset>
                <fieldset className="people-role-field">
                  <legend>Data access groups</legend>
                  {availableGroups.length === 0 ? (
                    <p className="muted">No groups yet. Create one first.</p>
                  ) : (
                    <div className="perm-subject-chips">
                      {availableGroups.map((g) => (
                        <button
                          key={g.id}
                          type="button"
                          className={`perm-subject-chip${editGroups.includes(g.id) ? " active" : ""}`}
                          onClick={() =>
                            setEditGroups((prev) =>
                              prev.includes(g.id)
                                ? prev.filter((x) => x !== g.id)
                                : [...prev, g.id],
                            )
                          }
                        >
                          {g.label}
                        </button>
                      ))}
                    </div>
                  )}
                </fieldset>
                {error ? <p className="danger">{error}</p> : null}
                <footer className="overlay-actions">
                  <Button
                    type="button"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => setEditPerson(null)}
                  >
                    Cancel
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => void resetPassword()}
                  >
                    Reset password
                  </Button>
                  <Button type="submit" disabled={busy}>
                    {busy ? "Saving…" : "Save changes"}
                  </Button>
                </footer>
              </form>
            </div>
          </div>
        </OverlayPortal>
      ) : null}

      {inviteOpen ? (
        <OverlayPortal>
        <div
          className="overlay-backdrop overlay-backdrop--center"
          role="presentation"
          onClick={() => !busy && setInviteOpen(false)}
        >
          <div
            className="overlay-panel"
            role="dialog"
            aria-modal="true"
            aria-labelledby="invite-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="overlay-head">
              <div>
                <h2 id="invite-title">Create a team member</h2>
                <p className="muted">
                  Creates a local account and shows a temporary password (no SMTP in OSS).
                </p>
              </div>
              <button
                type="button"
                className="overlay-close"
                onClick={() => setInviteOpen(false)}
                disabled={busy}
              >
                Close
              </button>
            </header>
            <form className="overlay-body stack" onSubmit={sendInvite}>
              <label>
                Email address
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@company.com"
                  required
                  autoFocus
                />
              </label>

              <fieldset className="people-role-field">
                <legend>Workspace role</legend>
                <p className="muted people-field-hint">
                  {viewerIsAdmin
                    ? "Controls Facet product permissions (not which database tables they can query)."
                    : "Editors can invite members only. Ask an admin to create another editor."}
                </p>
                <div className="people-role-list">
                  {roleChoices.map((r) => (
                    <label
                      key={r.id}
                      className={`people-role-option${inviteRole === r.id ? " active" : ""}`}
                    >
                      <input
                        type="radio"
                        name="invite-role"
                        checked={inviteRole === r.id}
                        onChange={() => setInviteRole(r.id)}
                      />
                      <span>
                        <strong>{r.label}</strong>
                        <span className="muted">{r.hint}</span>
                      </span>
                    </label>
                  ))}
                </div>
              </fieldset>

              <fieldset className="people-role-field">
                <legend>Data access groups</legend>
                <p className="muted people-field-hint">
                  Assign groups now so they can query data immediately after invite. You can change
                  this later from their member profile.
                </p>
                {availableGroups.length === 0 ? (
                  <p className="muted">
                    {viewerIsAdmin ? (
                      <>
                        No groups yet. You can invite now and assign groups later, or{" "}
                        <button
                          type="button"
                          className="linkish"
                          onClick={() => {
                            setInviteOpen(false);
                            setGroupOpen(true);
                          }}
                        >
                          create a group first
                        </button>
                        .
                      </>
                    ) : (
                      "No groups yet. You can invite now; ask an admin to create data groups."
                    )}
                  </p>
                ) : (
                  <div className="perm-subject-chips">
                    {availableGroups.map((g) => (
                      <button
                        key={g.id}
                        type="button"
                        className={`perm-subject-chip${selectedGroups.includes(g.id) ? " active" : ""}`}
                        onClick={() => toggleGroup(g.id)}
                      >
                        {g.label}
                      </button>
                    ))}
                  </div>
                )}
              </fieldset>

              {error ? <p className="danger">{error}</p> : null}

              <footer className="overlay-actions">
                <Button
                  type="button"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => setInviteOpen(false)}
                >
                  Cancel
                </Button>
                <Button type="submit" disabled={busy}>
                  {busy ? "Creating…" : "Create account"}
                </Button>
              </footer>
            </form>
          </div>
        </div>
        </OverlayPortal>
      ) : null}

      {inviteCred ? (
        <OverlayPortal>
          <div
            className="overlay-backdrop overlay-backdrop--center"
            role="presentation"
            onClick={() => setInviteCred(null)}
          >
            <div
              className="overlay-panel overlay-panel--sm"
              role="dialog"
              aria-modal="true"
              aria-labelledby="invite-cred-title"
              onClick={(e) => e.stopPropagation()}
            >
              <header className="overlay-head">
                <div>
                  <h2 id="invite-cred-title">Share credentials</h2>
                  <p className="muted">
                    No email is sent. Copy this temporary password and share it out of band.
                  </p>
                </div>
                <button
                  type="button"
                  className="overlay-close"
                  onClick={() => setInviteCred(null)}
                >
                  Close
                </button>
              </header>
              <div className="overlay-body stack">
                <p style={{ margin: 0 }}>
                  <strong>{inviteCred.email}</strong> can sign in now, then must set a new password.
                </p>
                <label>
                  Temporary password
                  <input
                    className="mono"
                    readOnly
                    value={inviteCred.temporary_password}
                    onFocus={(e) => e.currentTarget.select()}
                  />
                </label>
                <footer className="overlay-actions">
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(inviteCred.temporary_password);
                        setFlash("Temporary password copied.");
                      } catch {
                        setFlash("Select and copy the temporary password manually.");
                      }
                    }}
                  >
                    Copy password
                  </Button>
                  <Button type="button" onClick={() => setInviteCred(null)}>
                    Done
                  </Button>
                </footer>
              </div>
            </div>
          </div>
        </OverlayPortal>
      ) : null}

      {groupOpen ? (
        <OverlayPortal>
        <div
          className="overlay-backdrop overlay-backdrop--center"
          role="presentation"
          onClick={() => !busy && setGroupOpen(false)}
        >
          <div
            className="overlay-panel overlay-panel--sm"
            role="dialog"
            aria-modal="true"
            aria-labelledby="group-title"
            onClick={(e) => e.stopPropagation()}
          >
            <header className="overlay-head">
              <div>
                <h2 id="group-title">New data access group</h2>
                <p className="muted">A team or function that will receive table and column grants.</p>
              </div>
              <button
                type="button"
                className="overlay-close"
                onClick={() => setGroupOpen(false)}
                disabled={busy}
              >
                Close
              </button>
            </header>
            <form className="overlay-body stack" onSubmit={createGroup}>
              <label>
                Group name
                <input
                  value={newGroup}
                  onChange={(e) => setNewGroup(e.target.value)}
                  placeholder="e.g. finance"
                  required
                  autoFocus
                />
              </label>
              {error ? <p className="danger">{error}</p> : null}
              <footer className="overlay-actions">
                <Button
                  type="button"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => setGroupOpen(false)}
                >
                  Cancel
                </Button>
                <Button type="submit" disabled={busy || !newGroup.trim()}>
                  Create group
                </Button>
              </footer>
            </form>
          </div>
        </div>
        </OverlayPortal>
      ) : null}
    </Shell>
  );
}
