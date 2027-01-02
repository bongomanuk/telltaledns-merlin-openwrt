//! Identity replication (REQ: CLU-003, API-003; ADR-045; T9.1): the primary's users, recovery
//! codes, and API tokens as one document, and how a replica takes it in.
//!
//! Only hashes travel (Argon2id password hashes, token and recovery-code hashes) plus TOTP
//! secrets, over the cluster's mTLS channel, as ADR-045 decided. Sessions never travel: each
//! node keeps its own.
//!
//! A replica's rows are marked by `origin`: `cluster` (from the primary) or `local` (made on
//! this node before it joined, or an SSO user it signed in itself). Importing:
//! - upserts every primary user by name, keeping the local row ID (so this node's sessions
//!   stay valid); a `local` user of the same name becomes the primary's (the primary wins);
//! - deletes `cluster` users the primary no longer has (their sessions and tokens go too);
//! - keeps `local` users the primary doesn't have, so nobody is locked out of a node;
//! - upserts the primary's tokens by ID (keeping when this node last saw each used) and
//!   deletes `cluster` tokens it dropped;
//! - replaces the primary users' recovery codes, keeping the ones used on this node used;
//! - never moves a TOTP replay window backwards.
//!
//! A removal of a user or a token is also recorded ([`Removed`], ADR-339) and travels with the
//! document: every node that takes it in removes those rows, however they got there, keeps the
//! record, and doesn't take them in again. A document never leaves a node without an enabled
//! admin. Under a later primary's document, a token of one of the cluster's accounts that the
//! document doesn't have is removed, wherever it was made.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use super::{Result, State, i, u};

/// A user as replicated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdUser {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    /// Hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub totp_last_step: u64,
    pub allow_basic_api: bool,
    pub disabled: bool,
    pub created: u64,
    pub password_changed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_subject: Option<String>,
}

/// A recovery code as replicated (its owner by the primary's user ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdRecovery {
    pub user_id: i64,
    /// Hex.
    pub code_hash: String,
    pub used: bool,
}

/// An API token as replicated (its owner by the primary's user ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdToken {
    pub id: String,
    pub user_id: i64,
    pub name: String,
    /// Hex.
    pub secret_hash: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
    pub created: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_scopes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_rate_per_minute: Option<u32>,
    /// REQ: OBS-035 (T14.13) — a display token's networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_networks: Option<String>,
}

/// A removed user account.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RemovedUser {
    /// In lower case.
    pub name: String,
    /// When the account was made: a later account of the same name is another one.
    pub created: u64,
    /// When it was removed.
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_subject: Option<String>,
}

/// REQ: CLU-003, API-003 (ADR-339) — the removals of users and tokens made on a primary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removed {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub users: BTreeSet<RemovedUser>,
    /// Token IDs.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub tokens: BTreeSet<String>,
}

impl Removed {
    pub fn is_empty(&self) -> bool {
        self.users.is_empty() && self.tokens.is_empty()
    }

    /// Adds `other`'s removals; whether any was new.
    fn add(&mut self, other: &Self) -> bool {
        let before = (self.users.len(), self.tokens.len());
        self.users.extend(other.users.iter().cloned());
        self.tokens.extend(other.tokens.iter().cloned());
        before != (self.users.len(), self.tokens.len())
    }

    /// Whether this account was removed: the same name and creation time, or an account of the
    /// same single sign-on identity made before the removal.
    fn covers(
        &self,
        name: &str,
        created: u64,
        provider: Option<&str>,
        subject: Option<&str>,
    ) -> bool {
        self.users.iter().any(|r| {
            (r.created == created && r.name == name.to_ascii_lowercase())
                || (r.oidc_subject.is_some()
                    && r.oidc_subject.as_deref() == subject
                    && r.oidc_provider.as_deref() == provider
                    && created < r.at)
        })
    }
}

/// The `meta` key the removals are kept under.
const REMOVED: &str = "identity_removed";

pub(super) fn removed_of(c: &Connection) -> rusqlite::Result<Removed> {
    let text: Option<String> = c
        .query_row("SELECT value FROM meta WHERE key = ?1", [REMOVED], |r| {
            r.get(0)
        })
        .optional()?;
    match text {
        Some(t) => serde_json::from_str(&t).map_err(|_| bad("record of removals")),
        None => Ok(Removed::default()),
    }
}

fn put_removed(c: &Connection, removed: &Removed) -> rusqlite::Result<()> {
    let text = serde_json::to_string(removed).map_err(|_| bad("record of removals"))?;
    c.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![REMOVED, text],
    )
    .map(|_| ())
}

/// REQ: CLU-003, API-003 (ADR-339) — records removals, in the transaction that makes them.
pub(super) fn record_removed(c: &Connection, removed: &Removed) -> rusqlite::Result<()> {
    let mut all = removed_of(c)?;
    if all.add(removed) {
        put_removed(c, &all)?;
    }
    Ok(())
}

/// An account made now under this name is another one than any removed.
pub(super) fn forget_removal(c: &Connection, name: &str, created: u64) -> rusqlite::Result<()> {
    let mut all = removed_of(c)?;
    let before = all.users.len();
    let name = name.to_ascii_lowercase();
    all.users
        .retain(|r| !(r.created == created && r.name == name));
    if all.users.len() != before {
        put_removed(c, &all)?;
    }
    Ok(())
}

fn enabled_admins(c: &Connection) -> rusqlite::Result<i64> {
    c.query_row(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0",
        [],
        |r| r.get(0),
    )
}

/// Every identity on the primary, in a stable order (so equal content hashes equally).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identities {
    pub users: Vec<IdUser>,
    pub recovery: Vec<IdRecovery>,
    pub tokens: Vec<IdToken>,
    /// Left out when there are none, so such a document reads as it did before.
    #[serde(default, skip_serializing_if = "Removed::is_empty")]
    pub removed: Removed,
}

/// What an import changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub users_added: usize,
    pub users_updated: usize,
    pub users_removed: usize,
    /// Users only on this node, kept.
    pub local_kept: Vec<String>,
    /// Local users the primary also has: the primary's record replaced them.
    pub replaced_local: Vec<String>,
    pub tokens: usize,
    /// REQ: CLU-003, API-003 (T10.7) — this node's IDs of users whose password changed, who
    /// were disabled, or whose local account the primary's replaced: their sign-in sessions
    /// here were ended, as the primary ends them, and cached Basic results must be dropped.
    /// Removed users are listed too.
    pub signed_out: Vec<i64>,
    /// REQ: CLU-003, API-003 (ADR-339) — admins left as they were, because the document would
    /// have left this node without one.
    pub admins_kept: Vec<String>,
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(s.get(k..k + 2)?, 16).ok())
        .collect()
}

fn bad(what: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("identities: bad {what}"))
}

impl State {
    /// This node's identities, to publish (the primary).
    pub fn export_identities(&self) -> Result<Identities> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, username, password_hash, role, totp_secret, totp_enabled, totp_last_step,
                        allow_basic_api, disabled, created, password_changed, oidc_provider, oidc_subject
                 FROM users ORDER BY id",
            )?;
            let users = st
                .query_map([], |r| {
                    Ok(IdUser {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        role: r.get(3)?,
                        totp_secret: r.get::<_, Option<Vec<u8>>>(4)?.map(|b| hex(&b)),
                        totp_enabled: r.get(5)?,
                        totp_last_step: u(r.get(6)?),
                        allow_basic_api: r.get(7)?,
                        disabled: r.get(8)?,
                        created: u(r.get(9)?),
                        password_changed: u(r.get(10)?),
                        oidc_provider: r.get(11)?,
                        oidc_subject: r.get(12)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT user_id, code_hash, used FROM recovery_codes ORDER BY user_id, code_hash",
            )?;
            let recovery = st
                .query_map([], |r| {
                    Ok(IdRecovery {
                        user_id: r.get(0)?,
                        code_hash: hex(&r.get::<_, Vec<u8>>(1)?),
                        used: r.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT id, user_id, name, secret_hash, scope, expires, created,
                        agent_scopes, agent_group, agent_rate_per_minute, display_networks
                 FROM tokens ORDER BY id",
            )?;
            let tokens = st
                .query_map([], |r| {
                    Ok(IdToken {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        name: r.get(2)?,
                        secret_hash: hex(&r.get::<_, Vec<u8>>(3)?),
                        scope: r.get(4)?,
                        expires: r.get::<_, Option<i64>>(5)?.map(u),
                        created: u(r.get(6)?),
                        agent_scopes: r.get(7)?,
                        agent_group: r.get(8)?,
                        agent_rate_per_minute: r
                            .get::<_, Option<i64>>(9)?
                            .and_then(|n| u32::try_from(n).ok()),
                        display_networks: r.get(10)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Identities {
                users,
                recovery,
                tokens,
                removed: removed_of(c)?,
            })
        })
    }

    /// Takes in the primary's identities (a replica); see the module docs. One transaction:
    /// a bad document changes nothing.
    pub fn import_identities(&self, ids: &Identities) -> Result<ImportReport> {
        self.import_identities_from(ids, false)
    }

    /// [`State::import_identities`]; `later_term`: the document is from a primary of a later
    /// term than any this node led, so it has the last word on the cluster accounts' tokens.
    pub fn import_identities_from(
        &self,
        ids: &Identities,
        later_term: bool,
    ) -> Result<ImportReport> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let had_admin = enabled_admins(&tx)? > 0;
        let rep = import_into(&tx, ids, later_term, false)?;
        // REQ: CLU-003, API-003 (ADR-339) — never without an admin: take it in again, leaving
        // the admins as they are.
        if had_admin && enabled_admins(&tx)? == 0 {
            drop(tx);
            let tx = conn.transaction()?;
            let rep = import_into(&tx, ids, later_term, true)?;
            tx.commit()?;
            return Ok(rep);
        }
        tx.commit()?;
        Ok(rep)
    }

    /// REQ: CLU-003 (ADR-339) — drops the records of removals: a node that joins a cluster starts
    /// with none.
    pub fn forget_identity_removals(&self) -> Result<()> {
        self.lock()
            .execute("DELETE FROM meta WHERE key = ?1", [REMOVED])?;
        Ok(())
    }

    /// REQ: CLU-003 (T10.7, ADR-143) — drops every user and token a primary sent this node (a
    /// resolver pod, which serves no API); its own stay. Returns the users dropped.
    pub fn drop_cluster_identities(&self) -> Result<usize> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let users = tx.execute("DELETE FROM users WHERE origin = 'cluster'", [])?;
        tx.execute("DELETE FROM tokens WHERE origin = 'cluster'", [])?;
        tx.commit()?;
        Ok(users)
    }
}

/// A user row of this node, as the import looks at it.
struct Row {
    id: i64,
    username: String,
    origin: String,
    totp_last_step: i64,
    password_hash: String,
    disabled: bool,
    role: String,
    created: u64,
    oidc_provider: Option<String>,
    oidc_subject: Option<String>,
}

const ROW: &str = "SELECT id, username, origin, totp_last_step, password_hash, disabled, role, \
     created, oidc_provider, oidc_subject FROM users";

impl Row {
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            username: r.get(1)?,
            origin: r.get(2)?,
            totp_last_step: r.get(3)?,
            password_hash: r.get(4)?,
            disabled: r.get(5)?,
            role: r.get(6)?,
            created: u(r.get(7)?),
            oidc_provider: r.get(8)?,
            oidc_subject: r.get(9)?,
        })
    }

    fn is_admin(&self) -> bool {
        self.role == "admin" && !self.disabled
    }

    fn is_removed(&self, removed: &Removed) -> bool {
        removed.covers(
            &self.username,
            self.created,
            self.oidc_provider.as_deref(),
            self.oidc_subject.as_deref(),
        )
    }
}

/// [`State::import_identities_from`] inside `tx`. With `spare_admins`, no enabled admin of this node
/// is removed, demoted, or disabled.
#[allow(clippy::too_many_lines)] // users, then codes, then tokens
fn import_into(
    tx: &Transaction<'_>,
    ids: &Identities,
    later_term: bool,
    spare_admins: bool,
) -> rusqlite::Result<ImportReport> {
    let mut rep = ImportReport::default();
    // REQ: CLU-003, API-003 (ADR-339) — keep every removal seen: it is part of what this node
    // sends when it publishes.
    let mut removed = removed_of(tx)?;
    if removed.add(&ids.removed) {
        put_removed(tx, &removed)?;
    }
    // The primary's user ID → this node's.
    let mut map = std::collections::HashMap::new();
    for p in &ids.users {
        let secret = match &p.totp_secret {
            Some(h) => Some(unhex(h).ok_or_else(|| bad("TOTP secret"))?),
            None => None,
        };
        if removed.covers(
            &p.username,
            p.created,
            p.oidc_provider.as_deref(),
            p.oidc_subject.as_deref(),
        ) {
            continue;
        }
        let mut existing = tx
            .query_row(
                &format!("{ROW} WHERE username = ?1"),
                [&p.username],
                Row::read,
            )
            .optional()?;
        if spare_admins
            && let Some(e) = &existing
            && e.is_admin()
            && (e.is_removed(&removed) || p.role != "admin" || p.disabled)
        {
            rep.admins_kept.push(e.username.clone());
            continue;
        }
        // A removed account's row gives way to a newer account of the same name.
        if let Some(e) = &existing
            && e.is_removed(&removed)
        {
            tx.execute("DELETE FROM users WHERE id = ?1", [e.id])?;
            rep.signed_out.push(e.id);
            rep.users_removed += 1;
            existing = None;
        }
        let local_id = if let Some(Row {
            id,
            origin,
            totp_last_step: step,
            password_hash: hash,
            disabled,
            ..
        }) = existing
        {
            if origin == "local" {
                rep.replaced_local.push(p.username.clone());
            }
            if origin == "local" || hash != p.password_hash || (p.disabled && !disabled) {
                // A display session belongs to its token, not the user's sign-ins.
                tx.execute(
                    "DELETE FROM sessions WHERE user_id = ?1 AND display_token IS NULL",
                    [id],
                )?;
                rep.signed_out.push(id);
            }
            tx.execute(
                    "UPDATE users SET password_hash = ?2, role = ?3, totp_secret = ?4, totp_enabled = ?5,
                         totp_last_step = ?6, allow_basic_api = ?7, disabled = ?8, created = ?9,
                         password_changed = ?10, oidc_provider = ?11, oidc_subject = ?12,
                         origin = 'cluster'
                     WHERE id = ?1",
                    params![
                        id,
                        p.password_hash,
                        p.role,
                        secret,
                        p.totp_enabled,
                        i(p.totp_last_step).max(step),
                        p.allow_basic_api,
                        p.disabled,
                        i(p.created),
                        i(p.password_changed),
                        p.oidc_provider,
                        p.oidc_subject
                    ],
                )?;
            rep.users_updated += 1;
            id
        } else {
            // A local SSO user may hold the same provider identity under another name.
            tx.execute(
                "DELETE FROM users WHERE origin = 'local' AND oidc_subject IS NOT NULL
                       AND oidc_provider = ?1 AND oidc_subject = ?2",
                params![p.oidc_provider, p.oidc_subject],
            )?;
            tx.execute(
                "INSERT INTO users (username, password_hash, role, totp_secret, totp_enabled,
                         totp_last_step, allow_basic_api, disabled, created, password_changed,
                         oidc_provider, oidc_subject, origin)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'cluster')",
                params![
                    p.username,
                    p.password_hash,
                    p.role,
                    secret,
                    p.totp_enabled,
                    i(p.totp_last_step),
                    p.allow_basic_api,
                    p.disabled,
                    i(p.created),
                    i(p.password_changed),
                    p.oidc_provider,
                    p.oidc_subject
                ],
            )?;
            rep.users_added += 1;
            tx.last_insert_rowid()
        };
        map.insert(p.id, local_id);
    }
    // Cluster users the primary dropped, and any user a removal covers (their sessions,
    // tokens, and codes cascade).
    let keep: Vec<i64> = map.values().copied().collect();
    let rows: Vec<Row> = {
        let mut st = tx.prepare(ROW)?;
        st.query_map([], Row::read)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for r in rows {
        let dropped = r.origin == "cluster" && !keep.contains(&r.id);
        if !dropped && !r.is_removed(&removed) {
            continue;
        }
        if spare_admins && r.is_admin() {
            if !rep.admins_kept.contains(&r.username) {
                rep.admins_kept.push(r.username);
            }
            continue;
        }
        tx.execute("DELETE FROM users WHERE id = ?1", [r.id])?;
        rep.signed_out.push(r.id);
        rep.users_removed += 1;
    }
    {
        let mut st =
            tx.prepare("SELECT username FROM users WHERE origin = 'local' ORDER BY username")?;
        rep.local_kept = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
    }
    // Recovery codes: the primary's, with any used here staying used.
    for local_id in map.values() {
        let used_here: Vec<Vec<u8>> = {
            let mut st =
                tx.prepare("SELECT code_hash FROM recovery_codes WHERE user_id = ?1 AND used = 1")?;
            st.query_map([local_id], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        tx.execute("DELETE FROM recovery_codes WHERE user_id = ?1", [local_id])?;
        for rc in ids
            .recovery
            .iter()
            .filter(|rc| map.get(&rc.user_id) == Some(local_id))
        {
            let h = unhex(&rc.code_hash).ok_or_else(|| bad("recovery code"))?;
            let used = rc.used || used_here.contains(&h);
            tx.execute(
                "INSERT INTO recovery_codes (user_id, code_hash, used) VALUES (?1, ?2, ?3)",
                params![local_id, h, used],
            )?;
        }
    }
    // Tokens: the primary's by ID (when this node last saw each used is its own).
    let mut ids_seen = Vec::new();
    for t in &ids.tokens {
        if removed.tokens.contains(&t.id) {
            continue;
        }
        let Some(owner) = map.get(&t.user_id) else {
            continue; // a token of a user the document doesn't have: skip it
        };
        let h = unhex(&t.secret_hash).ok_or_else(|| bad("token hash"))?;
        tx.execute(
            "INSERT INTO tokens (id, user_id, name, secret_hash, scope, expires, created,
                     agent_scopes, agent_group, agent_rate_per_minute, display_networks, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'cluster')
                 ON CONFLICT(id) DO UPDATE SET user_id = excluded.user_id, name = excluded.name,
                     secret_hash = excluded.secret_hash, scope = excluded.scope,
                     expires = excluded.expires, created = excluded.created,
                     agent_scopes = excluded.agent_scopes, agent_group = excluded.agent_group,
                     agent_rate_per_minute = excluded.agent_rate_per_minute,
                     display_networks = excluded.display_networks, origin = 'cluster'",
            params![
                t.id,
                owner,
                t.name,
                h,
                t.scope,
                t.expires.map(i),
                i(t.created),
                t.agent_scopes,
                t.agent_group,
                t.agent_rate_per_minute.map(i64::from),
                t.display_networks
            ],
        )?;
        ids_seen.push(t.id.clone());
    }
    let stale: Vec<String> = {
        let mut st = tx.prepare("SELECT id FROM tokens WHERE origin = 'cluster'")?;
        st.query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter(|id| !ids_seen.contains(id))
            .collect()
    };
    for id in stale.iter().chain(&removed.tokens) {
        tx.execute("DELETE FROM tokens WHERE id = ?1", [id])?;
    }
    // REQ: CLU-003, API-003 (ADR-339) — the document's tokens are the cluster's by now, so
    // what is still this node's own under a cluster account is one the document lacks.
    if later_term {
        tx.execute(
            "DELETE FROM tokens WHERE origin = 'local'
                   AND user_id IN (SELECT id FROM users WHERE origin = 'cluster')",
            [],
        )?;
    }
    rep.tokens = ids_seen.len();
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primary() -> State {
        let s = State::in_memory().unwrap();
        let a = s
            .create_user("admin", "$argon2id$a", "admin", false, 10)
            .unwrap()
            .id;
        let b = s
            .create_user("alice", "$argon2id$b", "viewer", false, 11)
            .unwrap()
            .id;
        s.set_totp(b, Some(&[1, 2, 3, 250]), true).unwrap();
        s.set_recovery_codes(b, &[vec![9, 9], vec![8, 8]]).unwrap();
        s.create_token("tok1", a, "ci", &[7; 32], "read", None, 20)
            .unwrap();
        s.create_token("tok2", b, "agent", &[6; 32], "read", Some(99), 21)
            .unwrap();
        s.set_token_agent("tok2", "analytics:read", Some("kids"), Some(30))
            .unwrap();
        s
    }

    /// REQ: CLU-003, API-003 (T9.1) — a replica takes the primary's users, codes, and
    /// tokens; its own users stay; the primary wins a name both have.
    #[test]
    fn clu_003_identities_replicate() {
        let p = primary();
        let doc = p.export_identities().unwrap();
        assert_eq!(doc.users.len(), 2);
        assert_eq!(doc.tokens.len(), 2);

        let r = State::in_memory().unwrap();
        let own = r
            .create_user("pi-admin", "$argon2id$pi", "admin", false, 5)
            .unwrap()
            .id;
        r.create_user("alice", "$argon2id$other", "admin", false, 6)
            .unwrap();
        r.create_session(&[1; 32], own, "csrf", 5, 1000, None)
            .unwrap();
        let rep = r.import_identities(&doc).unwrap();
        assert_eq!((rep.users_added, rep.users_updated), (1, 1));
        assert_eq!(rep.local_kept, vec!["pi-admin".to_owned()]);
        assert_eq!(rep.replaced_local, vec!["alice".to_owned()]);
        let alice = r.user_by_name("alice").unwrap().unwrap();
        assert_eq!(
            (alice.password_hash.as_str(), alice.role.as_str()),
            ("$argon2id$b", "viewer")
        );
        assert_eq!(alice.totp_secret.as_deref(), Some(&[1, 2, 3, 250][..]));
        assert_eq!(r.recovery_codes_left(alice.id).unwrap(), 2);
        let t = r.token("tok2").unwrap().unwrap();
        assert_eq!(
            (t.user_id, t.agent_group.as_deref(), t.expires),
            (alice.id, Some("kids"), Some(99))
        );
        assert!(
            r.session(&[1; 32]).unwrap().is_some(),
            "this node's sessions stay"
        );

        // Idempotent; a code used here stays used; when a token was used here is kept.
        assert!(r.use_recovery_code(alice.id, &[9, 9]).unwrap());
        r.touch_token("tok1", 500).unwrap();
        r.import_identities(&doc).unwrap();
        assert_eq!(r.recovery_codes_left(alice.id).unwrap(), 1);
        assert_eq!(r.token("tok1").unwrap().unwrap().last_used, Some(500));

        // The primary drops alice and tok1: gone here too, with her tokens.
        let admin = p.user_by_name("admin").unwrap().unwrap().id;
        assert!(p.delete_token("tok1", admin).unwrap());
        let a = p.user_by_name("alice").unwrap().unwrap();
        p.delete_user(a.id, 40).unwrap();
        let rep = r
            .import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert_eq!(rep.users_removed, 1);
        assert!(r.user_by_name("alice").unwrap().is_none());
        assert!(r.token("tok1").unwrap().is_none() && r.token("tok2").unwrap().is_none());
        assert!(r.user_by_name("pi-admin").unwrap().is_some());
    }

    /// REQ: CLU-003, API-003 (T10.7) — a password changed or an account disabled on the
    /// primary ends that user's sign-in sessions on the replica (not a wall's display
    /// session); an unchanged import leaves them.
    #[test]
    fn clu_003_a_password_change_ends_replica_sessions() {
        let p = primary();
        let r = State::in_memory().unwrap();
        r.import_identities(&p.export_identities().unwrap())
            .unwrap();
        let admin = r.user_by_name("admin").unwrap().unwrap().id;
        let alice = r.user_by_name("alice").unwrap().unwrap().id;
        r.create_session(&[1; 32], admin, "c1", 5, 1000, None)
            .unwrap();
        r.create_session(&[2; 32], alice, "c2", 5, 1000, None)
            .unwrap();
        let rep = r
            .import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert!(rep.signed_out.is_empty(), "{:?}", rep.signed_out);
        assert!(r.session(&[1; 32]).unwrap().is_some());

        let pa = p.user_by_name("admin").unwrap().unwrap().id;
        p.set_password(pa, "$argon2id$new", 50).unwrap();
        let pb = p.user_by_name("alice").unwrap().unwrap().id;
        p.update_user(pb, None, Some(true), None).unwrap();
        let rep = r
            .import_identities(&p.export_identities().unwrap())
            .unwrap();
        let mut out = rep.signed_out.clone();
        out.sort_unstable();
        assert_eq!(out, vec![admin, alice]);
        assert!(r.session(&[1; 32]).unwrap().is_none(), "password changed");
        assert!(r.session(&[2; 32]).unwrap().is_none(), "disabled");
    }

    /// REQ: CLU-003 (T9.1) — a damaged document changes nothing.
    #[test]
    fn clu_003_bad_identities_change_nothing() {
        let p = primary();
        let mut doc = p.export_identities().unwrap();
        doc.tokens[0].secret_hash = "zz".into();
        let r = State::in_memory().unwrap();
        assert!(r.import_identities(&doc).is_err());
        assert_eq!(r.user_count().unwrap(), 0);
    }

    /// A node that takes in `from`'s document.
    fn takes(node: &State, from: &State) -> ImportReport {
        node.import_identities(&from.export_identities().unwrap())
            .unwrap()
    }

    /// REQ: CLU-003, API-003 (ADR-339) — removals are carried to every node, whoever had made
    /// the account or token.
    #[test]
    fn clu_003_removals_are_carried_to_every_node() {
        // `a` made everything as primary; `b` and `c` took it in.
        let a = primary();
        let (b, c) = (State::in_memory().unwrap(), State::in_memory().unwrap());
        takes(&b, &a);
        takes(&c, &a);
        let alice = a.user_by_name("alice").unwrap().unwrap().id;
        a.create_session(&[3; 32], alice, "c", 5, 1000, None)
            .unwrap();

        let admin = b.user_by_name("admin").unwrap().unwrap().id;
        assert!(b.delete_token("tok1", admin).unwrap());
        let gone = b.user_by_name("alice").unwrap().unwrap().id;
        assert!(b.delete_user(gone, 40).unwrap());
        takes(&c, &b);

        // From `c`, which only took the removals in: `a` still gets them.
        let rep = takes(&a, &c);
        assert!(rep.signed_out.contains(&alice), "{rep:?}");
        assert_eq!(rep.users_removed, 1);
        assert!(a.user_by_name("alice").unwrap().is_none());
        assert!(a.token("tok1").unwrap().is_none() && a.token("tok2").unwrap().is_none());
        assert!(a.session(&[3; 32]).unwrap().is_none());

        // A document that still lists them adds nothing.
        let stale = primary();
        takes(&a, &stale);
        assert!(a.user_by_name("alice").unwrap().is_none());
        assert!(a.token("tok1").unwrap().is_none());
        assert_eq!(
            a.export_identities().unwrap().removed,
            b.export_identities().unwrap().removed
        );
    }

    /// REQ: CLU-003, API-003 (ADR-339) — a later primary's document has the last word on the
    /// tokens of the cluster's accounts; tokens of this node's own accounts stay.
    #[test]
    fn clu_003_a_later_primary_decides_the_cluster_accounts_tokens() {
        let p = primary();
        let r = State::in_memory().unwrap();
        takes(&r, &p);
        let admin = r.user_by_name("admin").unwrap().unwrap().id;
        let own = r
            .create_user("pi-admin", "$argon2id$pi", "admin", false, 5)
            .unwrap()
            .id;
        r.create_token("here-cluster", admin, "x", &[1; 32], "read", None, 30)
            .unwrap();
        r.create_token("here-own", own, "y", &[2; 32], "read", None, 30)
            .unwrap();
        let doc = p.export_identities().unwrap();
        r.import_identities_from(&doc, false).unwrap();
        assert!(r.token("here-cluster").unwrap().is_some());
        r.import_identities_from(&doc, true).unwrap();
        assert!(r.token("here-cluster").unwrap().is_none());
        assert!(r.token("here-own").unwrap().is_some());
        assert!(r.token("tok1").unwrap().is_some());
    }

    /// REQ: CLU-003 (ADR-339) — an account made on a node before it joined is never removed
    /// just because a document doesn't have it.
    #[test]
    fn clu_003_a_nodes_own_account_stays() {
        let p = primary();
        let r = State::in_memory().unwrap();
        r.create_user("pi-admin", "$argon2id$pi", "admin", false, 5)
            .unwrap();
        takes(&r, &p);
        let a = p.user_by_name("alice").unwrap().unwrap().id;
        p.delete_user(a, 40).unwrap();
        takes(&r, &p);
        assert!(r.user_by_name("pi-admin").unwrap().is_some());
    }

    /// REQ: CLU-003, API-003 (ADR-339) — a document never leaves a node without an admin.
    #[test]
    fn clu_003_an_import_keeps_an_admin() {
        let r = State::in_memory().unwrap();
        takes(&r, &primary());
        let admin = r.user_by_name("admin").unwrap().unwrap();
        let mut doc = primary().export_identities().unwrap();
        doc.users.retain(|u| u.username != "admin");
        doc.removed.users.insert(RemovedUser {
            name: "admin".into(),
            created: admin.created,
            at: 40,
            oidc_provider: None,
            oidc_subject: None,
        });
        let rep = r.import_identities(&doc).unwrap();
        assert_eq!(rep.admins_kept, vec!["admin".to_owned()]);
        assert!(rep.signed_out.is_empty(), "{rep:?}");
        assert!(r.user_by_name("admin").unwrap().is_some());

        // Once the document brings another admin, the removal takes effect.
        let p = primary();
        p.create_user("root", "$argon2id$r", "admin", false, 30)
            .unwrap();
        let mut with_root = p.export_identities().unwrap();
        with_root.users.retain(|u| u.username != "admin");
        let rep = r.import_identities(&with_root).unwrap();
        assert_eq!(rep.admins_kept, Vec::<String>::new());
        assert!(r.user_by_name("admin").unwrap().is_none());
    }

    /// REQ: CLU-003 (ADR-339) — an account made again under a removed name is another one.
    #[test]
    fn clu_003_a_name_used_again_is_taken_in() {
        let p = primary();
        let r = State::in_memory().unwrap();
        takes(&r, &p);
        let old = p.user_by_name("alice").unwrap().unwrap().id;
        p.delete_user(old, 40).unwrap();
        p.create_user("Alice", "$argon2id$again", "viewer", false, 50)
            .unwrap();
        takes(&r, &p);
        let now = r.user_by_name("alice").unwrap().unwrap();
        assert_eq!(now.password_hash, "$argon2id$again");

        // Removed and made again within the same second.
        p.delete_user(p.user_by_name("alice").unwrap().unwrap().id, 50)
            .unwrap();
        p.create_user("alice", "$argon2id$third", "viewer", false, 50)
            .unwrap();
        assert!(
            p.export_identities()
                .unwrap()
                .removed
                .users
                .iter()
                .all(|u| u.created != 50)
        );
        let fresh = State::in_memory().unwrap();
        takes(&fresh, &p);
        assert!(fresh.user_by_name("alice").unwrap().is_some());
    }

    /// REQ: CLU-003, API-003 (ADR-339) — removing a single sign-on account removes older rows
    /// of that identity; a later sign-in makes a new one that stays.
    #[test]
    fn clu_003_a_removed_sign_on_account() {
        let p = primary();
        let bo = p
            .create_oidc_user("bo", "viewer", "corp", "s-1", 20)
            .unwrap()
            .id;
        // The same identity, signed in on another node under another name.
        let r = State::in_memory().unwrap();
        r.create_oidc_user("bo.corp", "viewer", "corp", "s-1", 25)
            .unwrap();
        p.delete_user(bo, 100).unwrap();
        takes(&r, &p);
        assert!(r.user_by_name("bo.corp").unwrap().is_none());

        r.create_oidc_user("bo.corp", "viewer", "corp", "s-1", 200)
            .unwrap();
        takes(&r, &p);
        assert!(r.user_by_name("bo.corp").unwrap().is_some());
    }

    /// REQ: CLU-003 (ADR-339, ADR-045) — a document without removals reads as before, and one
    /// from a version that records none is taken in.
    #[test]
    fn clu_003_a_document_without_removals() {
        let p = primary();
        let text = serde_json::to_string(&p.export_identities().unwrap()).unwrap();
        assert!(!text.contains("removed"), "{text}");
        let doc: Identities = serde_json::from_str(&text).unwrap();
        State::in_memory().unwrap().import_identities(&doc).unwrap();
    }

    /// REQ: CLU-003 (T10.7, ADR-143) — a resolver pod drops all it was sent, admins too.
    #[test]
    fn clu_003_a_resolver_pod_drops_what_it_was_sent() {
        let r = State::in_memory().unwrap();
        takes(&r, &primary());
        assert_eq!(r.drop_cluster_identities().unwrap(), 2);
        assert_eq!(r.user_count().unwrap(), 0);
    }

    /// REQ: CLU-003 (ADR-339) — a node that joins a cluster starts with no removal records: a
    /// sign-on account removed there before doesn't keep the cluster's one of that identity out.
    #[test]
    fn clu_003_joining_starts_without_removal_records() {
        let p = primary();
        p.create_oidc_user("bo", "viewer", "corp", "s-1", 20)
            .unwrap();
        // A node of its own, where the same identity signed in and was removed later.
        let n = State::in_memory().unwrap();
        let bo = n
            .create_oidc_user("bo", "viewer", "corp", "s-1", 50)
            .unwrap()
            .id;
        n.delete_user(bo, 100).unwrap();
        takes(&n, &p);
        assert!(n.user_by_name("bo").unwrap().is_none(), "while recorded");
        n.forget_identity_removals().unwrap();
        takes(&n, &p);
        assert!(n.user_by_name("bo").unwrap().is_some());
    }
}
