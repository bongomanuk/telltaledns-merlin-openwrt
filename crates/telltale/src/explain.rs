//! Explain (FLT-013): why a name is or isn't blocked for a client, and where it would go.
//!
//! Walks the query pipeline's stages (`spec/03` §3) with the pipeline's own helpers, on a
//! real parsed query, so the explanation can't drift from what the server does. Used by
//! `telltale explain`; from M3 also by `GET /api/v1/explain` and the `explain_decision` MCP
//! tool (`spec/05` §5, `spec/13`).

use std::net::IpAddr;

use serde::Serialize;
use telltale_config::BlockMode;
use telltale_filter::explain::{Explained, explain as explain_rules};
use telltale_filter::matcher::{Attribution, ClientCtx, Decision, RuleRef, Scratch, Tier};
use telltale_policy::{ClientTable, IdSource, Neighbors, Pause, RewriteTarget, Special, Workloads};
use telltale_proto::{
    NameBuf, Query, Section, build_query, class, parse_query, rcode, read_name, records, rtype,
};
use telltale_upstream::Question;

use crate::pipeline::{Dynamic, FilterState, Pipeline, ScheduleNow, unix_now};

/// What to explain.
#[derive(Debug, Clone)]
pub(crate) struct Request<'a> {
    pub(crate) name: &'a str,
    pub(crate) qtype: u16,
    pub(crate) client: IpAddr,
    /// The device's MAC, as the neighbor table would report it.
    pub(crate) mac: Option<[u8; 6]>,
    /// A DoH/DoT client ID.
    pub(crate) client_id: Option<&'a str>,
    /// REQ: FLT-005, FLT-013 (ADR-220) — the site of the node that would answer: groups with
    /// `nodes` apply at their sites only. `None`: this node's own.
    pub(crate) site: Option<&'a str>,
}

/// What the server would do with the query, and why.
#[derive(Debug, Serialize)]
pub(crate) struct Explanation {
    pub(crate) name: String,
    pub(crate) qtype: u16,
    pub(crate) client: ClientInfo,
    pub(crate) outcome: Outcome,
    /// One sentence for people.
    pub(crate) summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) block: Option<BlockInfo>,
    /// Blocking is paused for this client until this time (unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) paused_until: Option<u64>,
    /// Every matching rule, in precedence order. `None` until a filter snapshot is loaded.
    pub(crate) filter: Option<Explained>,
    /// The upstream group a forwarded query goes to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) route: Option<RouteInfo>,
    /// REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — the names this node's cached answer
    /// points to (its CNAME records, in answer order), each decided the way the pipeline decides
    /// a CNAME target. Empty with a `chain_note` when the answer can't be read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) chain: Vec<ChainHop>,
    /// REQ: FLT-007, FLT-013 (ADR-291) — why `chain` is empty, or cut short.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) chain_note: Option<String>,
    /// REQ: FLT-013, FLT-015 (ADR-328) — what the group's answer filter does with the answer.
    /// `None`: the group filters no addresses, or no address answer is looked up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) answer_filter: Option<AnswerFilterInfo>,
    /// The routing view of the upstream group the query goes to: which cached entry is this
    /// client's (REQ: FLT-007, ADR-291). Not part of the explanation's text.
    #[serde(skip)]
    pub(crate) view: Option<u16>,
    /// REQ: OBS-048 (ADR-308) — what decided the filtering step. `None` when the query is
    /// answered before filtering (refused, special, local) and for later steps (the group's AAAA
    /// filter, a rewrite, a route), which `summary` and `route` say as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) decided_by: Option<DecidedBy>,
    /// REQ: OBS-048 (ADR-308) — the quick rule that decides the asked name's filtering step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) deciding_rule: Option<QuickRuleRef>,
    pub(crate) notes: Vec<String>,
}

/// REQ: FLT-013, FLT-015 (ADR-328) — the answer filter (rebinding protection and
/// `block_answer_ips`) for the name that is looked up.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct AnswerFilterInfo {
    /// The group has `rebinding_protection`.
    pub(crate) rebinding_protection: bool,
    pub(crate) outcome: AnswerOutcome,
    /// `rebinding_allow` or `route`, when the query is exempt from rebinding protection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) exempt_by: Option<&'static str>,
    /// The domain that exempts it (absent where the query log's privacy level hides it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) exempt_domain: Option<String>,
    /// The address of the cached answer that is refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) address: Option<String>,
}

/// REQ: FLT-015 (ADR-328) — what becomes of the answer's addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AnswerOutcome {
    /// An address of the cached answer is refused: the answer is replaced by the block answer.
    Refused,
    /// No address is refused.
    Passes,
    /// There is no answer to read: the addresses are checked when it is looked up.
    Unknown,
    /// Blocking is paused for the group: nothing is checked.
    Paused,
    /// A name the answer points to blocks it first.
    NotChecked,
}

impl AnswerOutcome {
    /// The API's text for it.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Passes => "passes",
            Self::Unknown => "unknown",
            Self::Paused => "paused",
            Self::NotChecked => "not_checked",
        }
    }
}

/// REQ: OBS-048 (ADR-308) — which step of the pipeline decided the filtering of the asked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DecidedBy {
    /// A quick rule, allow or block, before any list.
    QuickRule,
    /// A block-everything schedule.
    Schedule,
    /// A list's `$dnsrewrite` answer.
    ListRewrite,
    /// The first enabled list rule that matches.
    List,
    /// A list rule matches but blocking is paused: nothing decides.
    Paused,
    /// No rule applies.
    #[serde(rename = "none")]
    NoRule,
}

impl DecidedBy {
    /// The API's text for it.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::QuickRule => "quick_rule",
            Self::Schedule => "schedule",
            Self::ListRewrite => "list_rewrite",
            Self::List => "list",
            Self::Paused => "paused",
            Self::NoRule => "none",
        }
    }
}

/// REQ: OBS-048 (ADR-308) — whether the winning list rule `r` matches but is superseded by an
/// earlier step (`by`): a quick rule or a schedule decides before the lists; a rewrite list
/// supersedes the other rules of its list (a winning modifier rule is a candidate for the
/// rewriting rule itself, so it is not marked: the conservative choice); with blocking paused the
/// match does not apply. `winner` itself is never changed.
pub(crate) fn overridden(
    by: Option<DecidedBy>,
    r: &telltale_filter::explain::ExplainedRule,
) -> bool {
    use telltale_filter::explain::RuleKind;
    r.winner
        && match by {
            Some(DecidedBy::QuickRule | DecidedBy::Schedule | DecidedBy::Paused) => true,
            Some(DecidedBy::ListRewrite) => r.kind != RuleKind::Modifier,
            Some(DecidedBy::List | DecidedBy::NoRule) | None => false,
        }
}

/// REQ: OBS-048 (ADR-308) — a quick rule as the policy holds it, for what an explanation says.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct QuickRuleRef {
    pub(crate) id: String,
    pub(crate) allow: bool,
    pub(crate) domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
    /// Device names, addresses and groups it applies to, as written; empty: everyone.
    pub(crate) targets: Vec<String>,
    /// Unix seconds; it stops applying then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expires: Option<i64>,
}

/// A quick rule's verdict for a name: allow or block, the rule, and the text explanations use.
pub(crate) struct QuickDecision {
    pub(crate) allow: bool,
    pub(crate) rule: QuickRuleRef,
    pub(crate) desc: String,
}

/// REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — what happens to one name a cached answer
/// points to.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ChainHop {
    /// The name that has the CNAME record.
    pub(crate) name: String,
    /// The name it points to.
    pub(crate) target: String,
    pub(crate) outcome: HopOutcome,
    /// The list, or `quick rule: ...`, that decides.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) list: Option<String>,
    /// `domain`, `modifier`, `regex` or `quick`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rule: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
}

/// REQ: FLT-007, FLT-013 (ADR-291) — a CNAME target's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HopOutcome {
    /// The answer is replaced by the block answer because of this name.
    Blocked,
    /// A quick allow or an allow rule decides for this name.
    Allowed,
    /// No rule applies (or no filter is loaded).
    Resolved,
    /// Not decided: an earlier name already blocked the answer, or blocking is paused.
    NotChecked,
}

/// REQ: FLT-007, FLT-013 (ADR-291) — the answer the chain is read from.
#[derive(Debug)]
pub(crate) enum CachedAnswer {
    /// The wire answer this node has cached for the explained name and type.
    Wire(Vec<u8>),
    /// REQ: FLT-015 (ADR-328) — a cached answer of another upstream group than this client's: the
    /// names it points to are shown, but its addresses say nothing of what this client is given.
    OtherView(Vec<u8>),
    /// Why there is none to read (said to the user in `chain_note`).
    Unavailable(String),
    /// Names are hidden at this query-log privacy level: none is read, and none is shown, here or
    /// in any other place an explanation names a name that the query log would hash (ADR-293).
    Hidden(String),
}

/// Reads the cached answer of the explained name for a routing view (`None`: no route chose one).
/// A reader that has no cache, such as the offline `telltale explain`, says why it can't.
pub(crate) type CachedReader<'a> = &'a dyn Fn(Option<u16>) -> CachedAnswer;

/// The most CNAME targets decided, as many as an answer's records are decoded for (`records.rs`).
const MAX_CHAIN_SCAN: usize = 64;
/// The most hops an explanation lists, always with the blocking one.
const MAX_CHAIN_SHOWN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// The client is outside `allowed_networks`.
    Refused,
    /// ANY, or a special-use name (`spec/04` §6) answered without forwarding.
    Special,
    /// Answered from local records (DNS-010).
    Local,
    /// A block rule wins.
    Blocked,
    /// An allow rule wins; resolved normally.
    Allowed,
    /// No rule applies (or blocking is paused); resolved normally.
    Resolved,
}

#[derive(Debug, Serialize)]
pub(crate) struct ClientInfo {
    pub(crate) ip: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mac: Option<String>,
    /// REQ: FLT-006 (ADR-183) — where the MAC comes from: `given` (the caller named it), or the
    /// MAC table's entry: `neighbor` (this host's kernel table), `router` (this node's router) or
    /// `peer` (another full member's router).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mac_from: Option<&'static str>,
    /// The configured client it was recognized as.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) device: Option<String>,
    pub(crate) identified_by: &'static str,
    /// Highest priority first; the first one's settings apply.
    pub(crate) groups: Vec<String>,
    /// REQ: FLT-005, FLT-013 (ADR-220) — the site `groups` are for, while groups have `nodes`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) site: Option<String>,
    /// REQ: FLT-005 (ADR-220) — the groups at each site, when they differ.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) groups_by_site: Vec<telltale_api::model::SiteGroups>,
    /// REQ: FLT-017 — the Kubernetes workload a pod address belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) workload: Option<WorkloadInfo>,
}

/// REQ: FLT-017 — a pod address's workload, its pod, and where the group came from.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct WorkloadInfo {
    pub(crate) name: String,
    pub(crate) pod: String,
    /// `pod_label`, `namespace_label`, `map`, `default_group`, or `none`.
    pub(crate) group_from: &'static str,
}

#[derive(Debug, Serialize)]
pub(crate) struct BlockInfo {
    pub(crate) list: String,
    pub(crate) mode: BlockMode,
    pub(crate) ttl: u32,
    pub(crate) ede_code: u16,
}

#[derive(Debug, Serialize)]
pub(crate) struct RouteInfo {
    pub(crate) group: String,
    /// A route chose the upstream group (an explicit `[[route]]`, or the client group's own
    /// `upstreams`), not just the default group.
    pub(crate) routed: bool,
    /// REQ: FLT-013, API-011, DNS-019 (ADR-199) — what chose it: [`route_source`].
    pub(crate) source: &'static str,
}

/// REQ: FLT-013, API-011, DNS-019 (ADR-199) — what chose a selection's upstream group: `route`
/// (an explicit `[[route]]`), `group_upstreams` (the client group's own `[[group]] upstreams`), or
/// `default`.
pub(crate) fn route_source(sel: &telltale_upstream::Selection<'_>) -> &'static str {
    match (sel.routed, sel.by_group_upstreams) {
        (true, false) => "route",
        (true, true) => "group_upstreams",
        (false, _) => "default",
    }
}

pub(crate) fn source_name(s: IdSource) -> &'static str {
    match s {
        IdSource::ClientId => "client_id",
        IdSource::EdnsMac => "edns_mac",
        IdSource::NeighborMac => "neighbor_mac",
        // REQ: FLT-006 (ADR-183) — the MAC a router reported for the address.
        IdSource::RouterMac => "router_mac",
        IdSource::Workload => "kubernetes",
        IdSource::Ip => "ip",
        IdSource::Cidr => "cidr",
        IdSource::Default => "default",
    }
}

/// REQ: FLT-006 (ADR-183) — the name of a MAC table source in an explanation and an identity:
/// `neighbor` (this host's kernel table), `router` (this node's router), `peer` (another full
/// member's router).
pub(crate) fn mac_from_name(f: telltale_policy::MacFrom) -> &'static str {
    match f {
        telltale_policy::MacFrom::Kernel => "neighbor",
        telltale_policy::MacFrom::Router => "router",
        telltale_policy::MacFrom::Peer => "peer",
    }
}

pub(crate) fn mac_text(m: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

/// The pipeline state an explanation reads.
pub(crate) struct State<'a> {
    pub(crate) dynamic: &'a Dynamic,
    pub(crate) filter: Option<&'a FilterState>,
    pub(crate) neighbors: &'a Neighbors,
    /// REQ: FLT-017 — pod addresses → workloads.
    pub(crate) workloads: &'a Workloads,
    pub(crate) pause: &'a Pause,
    /// REQ: FLT-010 — which schedules are on right now.
    pub(crate) schedules: &'a ScheduleNow,
}

/// Explains `req` against `st`, reading list sources through `source(list name)`. Without a cache
/// to read: `chain` is empty (REQ: FLT-007, ADR-291).
// REQ: FLT-013
pub(crate) fn explain(
    st: &State<'_>,
    req: &Request<'_>,
    source: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<Explanation, String> {
    let mut e = explain_with(st, req, source, &|_| {
        CachedAnswer::Unavailable("there is no cache to read here".into())
    })?;
    // What this says is for a running node; the command line's output stays as it was.
    e.chain_note = None;
    Ok(e)
}

/// [`explain`], with the cached answer of the explained name read through `cached` for the names
/// it points to (REQ: FLT-007, FLT-013, ADR-291): the chain is decided here, with the identity,
/// the list mask, the pause and the quick rules the explanation already works from.
pub(crate) fn explain_with(
    st: &State<'_>,
    req: &Request<'_>,
    source: impl Fn(&str) -> Option<Vec<u8>>,
    cached: CachedReader<'_>,
) -> Result<Explanation, String> {
    let mut e = explain_steps(st, req, &source, cached)?;
    if e.chain.is_empty() && e.chain_note.is_none() {
        e.chain_note = Some(chain_ineligible(e.outcome).into());
    }
    Ok(e)
}

/// [`explain_with`] on a running pipeline's state: what `GET /api/v1/explain` answers with.
/// (`Pipeline::explain` is the same without a cache to read.)
pub(crate) fn explain_pipeline(
    p: &Pipeline,
    req: &Request<'_>,
    source: impl Fn(&str) -> Option<Vec<u8>>,
    cached: CachedReader<'_>,
) -> Result<Explanation, String> {
    let dynamic = p.current();
    let filter = p.filter.load();
    let schedules = p.schedules.load();
    let st = State {
        dynamic: &dynamic,
        filter: filter.as_deref(),
        neighbors: &p.neighbors,
        workloads: &p.workloads,
        pause: &p.pause,
        schedules: &schedules,
    };
    explain_with(&st, req, source, cached)
}

/// REQ: FLT-007 (ADR-291) — why an outcome that reads no cached answer has no chain.
fn chain_ineligible(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Blocked => "the name itself is blocked, so no answer is fetched for it",
        Outcome::Refused => "the query is refused, so no answer is fetched for it",
        Outcome::Special | Outcome::Local => {
            "this answer is made here and not fetched, so it points to no other names"
        }
        Outcome::Allowed | Outcome::Resolved => {
            "this answer comes from a rewrite or a list rule and not from a fetched answer, so there is no cached answer to read"
        }
    }
}

#[allow(clippy::too_many_lines)] // the pipeline's steps, in order
fn explain_steps(
    st: &State<'_>,
    req: &Request<'_>,
    source: &impl Fn(&str) -> Option<Vec<u8>>,
    cached: CachedReader<'_>,
) -> Result<Explanation, String> {
    let name = NameBuf::from_presentation(req.name).map_err(|e| format!("name: {e}"))?;
    let mut buf = [0u8; 512];
    let len = build_query(&mut buf, 0, &name, req.qtype, class::IN, true, None)
        .map_err(|_| "name too long".to_owned())?;
    let q =
        parse_query(&buf[..len]).map_err(|_| "cannot build a query for this name".to_owned())?;
    let policy = &st.dynamic.policy;
    // The filter's client table is the one its masks were built for (they match after a
    // reload; before the first snapshot only the policy's exists).
    let own: &ClientTable = st.filter.map_or(&policy.clients, |f| &f.clients);
    // REQ: FLT-005, FLT-013 (ADR-220) — groups with `nodes` apply at their sites: for another site
    // than this node's the table is read as that site has it (the group numbers are the same).
    let sited;
    let clients: &ClientTable = match req.site {
        Some(s) if own.site_scoped() && s != own.site() => {
            sited = own.at_site(s);
            &sited
        }
        _ => own,
    };
    let other_site = !std::ptr::eq(clients, own);
    let given;
    let neighbors = match req.mac {
        Some(mac) => {
            given = Neighbors::default();
            given.replace([(req.client, mac)]);
            &given
        }
        None => st.neighbors,
    };
    let mut ident = clients.identify(req.client, req.client_id, None, neighbors, st.workloads);
    if other_site {
        // What nothing placed is the group that site gives it, in this table's group numbers: the
        // filter's masks are this node's.
        ident = clients.pin(ident);
    }
    let groups_by_site = site_groups(own, req, neighbors, st.workloads);
    // REQ: FLT-017 — a pod address is named by its workload (and `$client` rules match it).
    let workload = (ident.source == IdSource::Workload)
        .then(|| st.workloads.load())
        .and_then(|t| {
            t.get(req.client).map(|h| {
                (
                    WorkloadInfo {
                        name: h.workload.text.to_string(),
                        pod: h.pod.name.to_string(),
                        group_from: h.workload.origin.label(),
                    },
                    h.workload.origin,
                )
            })
        });
    let device = clients
        .client(ident)
        .map(|c| c.name.to_string())
        .or_else(|| workload.as_ref().map(|(w, _)| w.name.clone()));
    let mut e = Explanation {
        name: q.qname.display().to_string(),
        qtype: req.qtype,
        client: ClientInfo {
            ip: req.client,
            // The table is keyed by canonical addresses (an IPv4-mapped IPv6 client is its IPv4 one).
            mac: req
                .mac
                .or_else(|| neighbors.get(req.client.to_canonical()))
                .map(mac_text),
            // REQ: FLT-006 (ADR-183) — the caller's own MAC is `given`; else the table's source.
            mac_from: if req.mac.is_some() {
                Some("given")
            } else {
                neighbors
                    .entry(req.client.to_canonical())
                    .map(|e| mac_from_name(e.from))
            },
            device: device.clone(),
            identified_by: source_name(ident.source),
            groups: clients
                .group_names(ident)
                .iter()
                .map(ToString::to_string)
                .collect(),
            site: own.site_scoped().then(|| clients.site().to_owned()),
            groups_by_site,
            workload: workload.as_ref().map(|(w, _)| w.clone()),
        },
        outcome: Outcome::Resolved,
        summary: String::new(),
        block: None,
        paused_until: None,
        filter: None,
        route: None,
        chain: Vec::new(),
        chain_note: None,
        answer_filter: None,
        view: None,
        decided_by: None,
        deciding_rule: None,
        notes: Vec::new(),
    };
    // REQ: FLT-005 (ADR-220) — the answer says whose groups it gives.
    if own.site_scoped() {
        if other_site {
            e.notes.push(format!(
                "groups as a node of site `{}` has them (a group with `nodes` applies at its sites only)",
                clients.site()
            ));
        }
        if !e.client.groups_by_site.is_empty() && req.site.is_none() {
            e.notes.push(format!(
                "the group depends on the site of the node that answers: this is for this node's site `{}`; ask with `site` for another, or read `groups_by_site`",
                own.site()
            ));
        }
        // REQ: FLT-005, FLT-013 (ADR-220) — a site no group names: its devices get the groups that
        // have no `nodes`.
        if let Some(asked) = req.site
            && !own.selects_site(asked)
        {
            e.notes.push(format!(
                "no group names this site (`{}`): its devices get the groups without `nodes`",
                asked.trim()
            ));
        }
    } else if req.site.is_some() {
        e.notes
            .push("no group has `nodes`, so the site changes nothing".to_owned());
    }
    if let Some((w, origin)) = &workload {
        let group = clients.primary_group(ident).name.to_string();
        let from = if *origin == telltale_policy::GroupOrigin::None {
            "its network's group, as for any device".to_owned()
        } else {
            origin.words().to_owned()
        };
        e.notes.push(format!(
            "recognized as Kubernetes workload {} (pod {}), group {group} {from}",
            w.name, w.pod
        ));
    }

    // REQ: FLT-006 (ADR-238) — a forwarder's client needn't be allowed to ask itself.
    let forwarded = policy.forwarded_only(req.client);
    if forwarded {
        e.notes.push(format!(
            "{} is outside allowed_networks: asking directly it is REFUSED; this is the answer through a forwarder in trust_edns_ecs_from",
            req.client
        ));
    }
    let groups = clients.group_names(ident);
    let group = clients.primary_group(ident);
    let special = match answered_early(policy, &q, req.client, forwarded, groups) {
        Ok(special) => special,
        Err((outcome, summary)) => {
            e.outcome = outcome;
            e.summary = summary;
            // REQ: DNS-010, DNS-018 (ADR-293) — a local CNAME to a name that is not local data.
            if outcome == Outcome::Local {
                let cx = chain_cx(policy, st, clients, ident, req, device.as_deref());
                explain_chased(&mut e, st, &cx, &q, groups, source, cached);
            }
            return Ok(e);
        }
    };

    // Step 6: the filter.
    let mut winner = None;
    match st.filter {
        Some(f) => {
            let ctx = ClientCtx {
                ip: req.client,
                name: device.as_deref(),
                client_id: req.client_id,
            };
            let wire = q.qname.as_wire();
            let matches = f.matcher.matches(wire, q.qtype, &ctx, f.mask(ident));
            let explained = explain_rules(&f.matcher, wire, &matches, source);
            winner = explained
                .rules
                .iter()
                .find(|r| r.winner)
                .map(|r| (r.tier, r.list.clone()));
            e.filter = Some(explained);
        }
        None => e
            .notes
            .push("no filter snapshot is loaded yet, so nothing is blocked".into()),
    }
    // REQ: FLT-005 (T6.12, ADR-067) — quick rules decide before the lists shown above.
    let quick = quick_decision(
        policy,
        q.qname.as_wire(),
        ident,
        req.client,
        clients,
        st.pause,
    );
    if let Some(QuickDecision { allow, rule, desc }) = quick {
        // REQ: OBS-048 (ADR-308) — the quick rule decides this step, allow or block.
        e.decided_by = Some(DecidedBy::QuickRule);
        e.deciding_rule = Some(rule);
        if allow {
            e.outcome = Outcome::Allowed;
            e.summary =
                format!("allowed by a quick rule ({desc}), before any list; resolved normally");
        } else {
            e.outcome = Outcome::Blocked;
            e.summary = format!(
                "blocked by a quick rule ({desc}) for group {}: answered {}",
                group.name,
                block_answer_text(group.block.mode)
            );
            e.block = Some(BlockInfo {
                list: format!("quick rule: {desc}"),
                mode: group.block.mode,
                ttl: group.block.ttl,
                ede_code: group.block.ede_code,
            });
            return Ok(e);
        }
        if e.filter.is_some() {
            e.notes
                .push("quick rules decide before lists: the list matches below don't apply".into());
        }
    } else {
        if schedule_block(&mut e, st, clients, ident, group) {
            return Ok(e);
        }
        let mut rewritten_to = None;
        if list_rewrite_step(&mut e, st, &q, ident, req, &mut rewritten_to) {
            // REQ: FLT-015 (ADR-328) — a rewrite to a name: the answer filter meets the target's.
            if let Some(target) = rewritten_to.filter(|_| looks_up_rewrite(q.qtype)) {
                let cx = chain_cx(policy, st, clients, ident, req, device.as_deref());
                target_answer_filter(&mut e, &cx, &st.dynamic.router, &target, false);
            }
            return Ok(e);
        }
        if decide(&mut e, winner, group, st.pause) {
            return Ok(e);
        }
    }
    // REQ: FLT-016 (T12.5) — no IPv6 addresses for the group: after blocking, before rewrites.
    if q.qtype == telltale_proto::rtype::AAAA && group.filter_aaaa {
        e.outcome = Outcome::Special;
        e.summary = format!(
            "group {} gets no IPv6 addresses (filter_aaaa): answered NOERROR with no records",
            group.name
        );
        return Ok(e);
    }
    // The group's rewrites and safe search come after the filter (blocks above win).
    let rewritten = match group.rewrite_for(&q.qname) {
        Some(RewriteTarget::Name(target)) => Some(target),
        Some(RewriteTarget::Addr(_)) => None,
        None => Pipeline::safe_search_target(&q, group),
    };
    if rewrite_step(&mut e, &q, group) {
        if let Some(target) = rewritten.filter(|_| looks_up_rewrite(q.qtype)) {
            let cx = chain_cx(policy, st, clients, ident, req, device.as_deref());
            target_answer_filter(&mut e, &cx, &st.dynamic.router, &target, false);
        }
        return Ok(e);
    }

    // Step 7+: where a forwarded query goes.
    let groups = clients.group_names(ident);
    let selection = st.dynamic.router.select(&Question::from_query(&q), groups);
    e.view = selection.as_ref().map(|s| s.view);
    // Same rules as the pipeline's `resolve_or_defer`.
    if special == Some(Special::PrivatePtr)
        && crate::pipeline::private_ptr_answered_here(selection.as_ref())
    {
        // REQ: DNS-019 (ADR-014, ADR-199) — only an explicit `[[route]]` forwards it.
        e.outcome = Outcome::Special;
        e.summary = match selection.as_ref().filter(|s| s.by_group_upstreams) {
            Some(s) => format!(
                "private reverse lookup with no [[route]] for it: NXDOMAIN without forwarding (RFC 6303); the client group's own upstreams ({}) get the device's other names, and these only through a [[route]]",
                s.group.name
            ),
            None => "private reverse lookup with no [[route]] for it: NXDOMAIN without forwarding (RFC 6303)".into(),
        };
    } else if special == Some(Special::LocallyServed)
        && crate::pipeline::resolver_arpa_answered_here(selection.as_ref().map(|s| s.suffix_labels))
    {
        // REQ: DNS-019, UPS-007 (ADR-187) — forwarded only by a route for it or a name below it.
        e.outcome = Outcome::Special;
        e.summary = "resolver.arpa (encrypted-DNS discovery) with no [[route]] for resolver.arpa or a name below it: NOERROR with no records, without forwarding (RFC 9462)".into();
    } else if let Some(sel) = selection {
        e.route = Some(RouteInfo {
            group: sel.group.name.clone(),
            routed: sel.routed,
            source: route_source(&sel),
        });
    } else {
        e.notes
            .push("no upstream group serves this query: answered REFUSED".into());
    }
    // REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — the names this node's cached answer
    // points to, each decided as the pipeline decides a CNAME target.
    if matches!(e.outcome, Outcome::Resolved | Outcome::Allowed) {
        let cx = chain_cx(policy, st, clients, ident, req, device.as_deref());
        let answer = cached(e.view);
        // REQ: FLT-013, FLT-015 (ADR-328) — the addresses of this client's own cached answer.
        let own = match &answer {
            CachedAnswer::Wire(w) => Some(w.clone()),
            _ => None,
        };
        let blocked_at = fill_chain(&mut e, &cx, answer, source);
        if e.route.is_some() {
            answer_filter_step(
                &mut e,
                &cx,
                &st.dynamic.router,
                &q,
                own.as_deref(),
                blocked_at,
                false,
            );
        }
    }
    if st.filter.is_some() {
        e.notes.push(if e.chain.is_empty() {
            "CNAME targets in the upstream answer are checked too (FLT-007); any target can be explained by its name".into()
        } else {
            "CNAME targets in the upstream answer are checked too (FLT-007); the names this node's cached answer points to are in `chain`, and any target can be explained by its name".into()
        });
    }
    Ok(e)
}

/// What deciding a CNAME target reads (the same inputs as the explanation's own decision).
struct ChainCx<'a> {
    policy: &'a crate::pipeline::Policy,
    filter: Option<&'a FilterState>,
    clients: &'a ClientTable,
    ident: telltale_policy::Identity,
    client: IpAddr,
    client_id: Option<&'a str>,
    device: Option<&'a str>,
    group: &'a telltale_policy::Group,
    pause: &'a Pause,
    qtype: u16,
}

/// The [`ChainCx`] of an explanation: its identity and its primary group.
fn chain_cx<'a>(
    policy: &'a crate::pipeline::Policy,
    st: &State<'a>,
    clients: &'a ClientTable,
    ident: telltale_policy::Identity,
    req: &Request<'a>,
    device: Option<&'a str>,
) -> ChainCx<'a> {
    ChainCx {
        policy,
        filter: st.filter,
        clients,
        ident,
        client: req.client,
        client_id: req.client_id,
        device,
        group: clients.primary_group(ident),
        pause: st.pause,
        qtype: req.qtype,
    }
}

/// The last `labels` labels of `name`, as text.
fn parent_text(name: &NameBuf, labels: usize) -> String {
    let skip = name.label_count().saturating_sub(labels);
    let at: usize = name.labels().take(skip).map(|l| l.len() + 1).sum();
    let mut parent = NameBuf::default();
    match read_name(name.as_wire(), at, &mut parent) {
        Ok(_) => parent.display().to_string(),
        Err(_) => name.display().to_string(),
    }
}

/// The first address of `wire`'s answer records that `filter` refuses: the address, why, and how
/// many CNAME records come before it (REQ: FLT-015, ADR-328: what the pipeline's `cname_block`
/// reads, in its order).
fn refused_address(
    wire: &[u8],
    filter: &telltale_policy::AnswerFilter,
    exempt: bool,
) -> Result<Option<(IpAddr, &'static str, usize)>, telltale_proto::ParseError> {
    let mut cnames = 0;
    for r in records(wire)?.flatten() {
        if r.section != Section::Answer {
            continue;
        }
        let found = crate::pipeline::answers::find_address(wire, &r, |ip| {
            filter.refuses(ip, || exempt).map(|why| (ip, why, cnames))
        });
        if found.is_some() {
            return Ok(found);
        }
        if r.rtype == rtype::CNAME {
            cnames += 1;
        }
    }
    Ok(None)
}

/// REQ: FLT-013, FLT-015 (ADR-328) — what the answer filter of the client's group does with the
/// answer to `asked`, the query that is looked up: whether it is exempt from rebinding
/// protection and by what, and, with this node's cached answer in `answer`, which address is
/// refused. `blocked_at` is the CNAME record that blocks the answer by name; `hidden` keeps the
/// domain that exempts it unsaid. Only address queries have addresses to check.
#[allow(clippy::too_many_lines)] // one report, its cases in order
fn answer_filter_step(
    e: &mut Explanation,
    cx: &ChainCx<'_>,
    router: &telltale_upstream::Router,
    asked: &Query<'_>,
    answer: Option<&[u8]>,
    blocked_at: Option<usize>,
    hidden: bool,
) {
    use crate::pipeline::answers::Exemption;
    let group = cx.group;
    let Some(filter) = &group.answers else {
        return;
    };
    if !matches!(
        asked.qtype,
        rtype::A | rtype::AAAA | rtype::HTTPS | rtype::SVCB
    ) {
        return;
    }
    let groups = cx.clients.group_names(cx.ident);
    let exemption = filter
        .private
        .then(|| crate::pipeline::answers::exemption(filter, router, asked, groups))
        .flatten();
    let (exempt_by, exempt_domain) = match exemption {
        Some(Exemption::Allow(entry)) => ("rebinding_allow", entry.display().to_string()),
        Some(Exemption::Route { labels }) => ("route", parent_text(&asked.qname, labels)),
        None => ("", String::new()),
    };
    let exempt = exemption.is_some();
    let what = if filter.private {
        "rebinding protection"
    } else {
        "the group's block_answer_ips"
    };
    let mut info = AnswerFilterInfo {
        rebinding_protection: filter.private,
        outcome: AnswerOutcome::Unknown,
        exempt_by: exempt.then_some(exempt_by),
        exempt_domain: (exempt && !hidden).then(|| exempt_domain.clone()),
        address: None,
    };
    if exempt {
        let by = match (exempt_by, hidden) {
            (_, true) => String::new(),
            ("route", false) => format!(": a [[route]] for `{exempt_domain}` forwards it"),
            _ => format!(" by rebinding_allow `{exempt_domain}`"),
        };
        e.summary = format!("{}; exempt from rebinding protection{by}", e.summary);
    }
    // With nothing but the protection, and exempt from it, no address can be refused.
    let nothing_to_check = exempt && filter.deny.is_empty();
    if cx.pause.is_paused(&group.name, unix_now) {
        info.outcome = AnswerOutcome::Paused;
        e.summary = format!(
            "{}; the answer's addresses are not checked while blocking is paused for group {}",
            e.summary, group.name
        );
    } else if let Some(Ok(found)) = answer.map(|w| refused_address(w, filter, exempt)) {
        match found {
            Some((_, _, cnames)) if blocked_at.is_some_and(|at| cnames > at) => {
                info.outcome = AnswerOutcome::NotChecked;
            }
            // A blocked CNAME replaces the answer: nothing of it is left to pass.
            None if blocked_at.is_some() => info.outcome = AnswerOutcome::NotChecked,
            Some((ip, _, _)) => {
                info.outcome = AnswerOutcome::Refused;
                info.address = Some(ip.to_string());
                let denied = filter.denies(ip);
                let by = if denied {
                    "the group's block_answer_ips"
                } else {
                    "rebinding protection"
                };
                let lead = if e.outcome == Outcome::Allowed {
                    "the name is allowed"
                } else {
                    "no rule blocks the name"
                };
                e.summary = format!(
                    "{lead}, but {by} refuses this node's cached answer (address {ip}) for group {}: answered {} (the name itself: {})",
                    group.name,
                    block_answer_text(group.block.mode),
                    e.summary
                );
                if !denied {
                    e.notes.push(
                        "an allow rule does not exempt a name from rebinding protection: add the name to the group's rebinding_allow if it is meant to answer private addresses".into(),
                    );
                }
            }
            None => {
                info.outcome = AnswerOutcome::Passes;
                if !nothing_to_check {
                    e.summary = format!("{}; {what} passes this node's cached answer", e.summary);
                }
            }
        }
    } else if nothing_to_check {
        info.outcome = AnswerOutcome::Passes;
    } else {
        let what = if exempt {
            "the group's block_answer_ips"
        } else {
            what
        };
        e.summary = format!(
            "{}; {what} checks the addresses in the answer, which are not known before the lookup (no cached answer was checked)",
            e.summary
        );
    }
    // REQ: DNS-016 (ADR-328) — the A answer decides whether DNS64 makes one.
    if asked.qtype == rtype::AAAA && group.dns64.is_some() {
        e.notes.push(
            "DNS64 makes an AAAA answer from the name's A records only if the group's answer filter passes them: explain the A query too".into(),
        );
    }
    e.answer_filter = Some(info);
}

/// Whether a rewrite to a name (or safe search) looks the target up for `qtype`: HTTPS and
/// SVCB questions get no records without a lookup (`Pipeline::safe_search`).
fn looks_up_rewrite(qtype: u16) -> bool {
    !matches!(qtype, rtype::HTTPS | rtype::SVCB)
}

/// [`answer_filter_step`] for a name the query is answered through (a rewrite's target), whose
/// cached answer Explain does not read.
fn target_answer_filter(
    e: &mut Explanation,
    cx: &ChainCx<'_>,
    router: &telltale_upstream::Router,
    target: &NameBuf,
    hidden: bool,
) {
    let mut buf = [0u8; 512];
    let tq = build_query(&mut buf, 0, target, cx.qtype, class::IN, true, None)
        .ok()
        .and_then(|n| parse_query(buf.get(..n)?).ok());
    if let Some(tq) = tq {
        answer_filter_step(e, cx, router, &tq, None, None, hidden);
    }
}

/// What walking an answer's CNAME records found.
#[derive(Default)]
struct ChainWalk {
    hops: Vec<ChainHop>,
    /// The hop that blocks the answer, and what blocks it, in words.
    blocked: Option<(usize, String)>,
    /// The answer has more CNAME records than are decided.
    more: bool,
    /// The answer could not be read, or only up to a point.
    unreadable: bool,
}

/// REQ: FLT-007, FLT-013 (ADR-291, GitHub issue #230) — fills `e.chain` (and says in the summary
/// when a name the answer points to is blocked) from the cached answer `answer`. `e.outcome` is
/// about the queried name and stays as it is. Returns the CNAME record that blocks, if one does.
fn fill_chain(
    e: &mut Explanation,
    cx: &ChainCx<'_>,
    answer: CachedAnswer,
    source: &impl Fn(&str) -> Option<Vec<u8>>,
) -> Option<usize> {
    let wire = match answer {
        CachedAnswer::Wire(w) | CachedAnswer::OtherView(w) => w,
        CachedAnswer::Unavailable(why) | CachedAnswer::Hidden(why) => {
            e.chain_note = Some(why);
            return None;
        }
    };
    let walk = walk_chain(cx, &wire, source);
    if walk.hops.is_empty() {
        e.chain_note = Some(if walk.unreadable {
            "the cached answer can't be read, so the names it points to are not shown".into()
        } else {
            "the cached answer has no CNAME records, so it points to no other names".into()
        });
        return None;
    }
    if let Some((i, what)) = &walk.blocked
        && let Some(hop) = walk.hops.get(*i)
    {
        let own = if e.outcome == Outcome::Allowed {
            "the name is allowed"
        } else {
            "no rule blocks the name"
        };
        e.summary = format!(
            "{own}, but the name it points to, {}, is blocked by {what} for group {}: answered {} (the name itself: {})",
            hop.target,
            cx.group.name,
            block_answer_text(cx.group.block.mode),
            e.summary
        );
    }
    let total = walk.hops.len();
    let blocked_at = walk.blocked.as_ref().map(|(i, _)| *i);
    let mut hops = walk.hops;
    let mut notes = Vec::new();
    if total > MAX_CHAIN_SHOWN {
        match blocked_at {
            // The blocking name is always listed, even when it is past the cut.
            Some(b) if b >= MAX_CHAIN_SHOWN => {
                let blocking = hops.swap_remove(b);
                hops.truncate(MAX_CHAIN_SHOWN);
                if b > MAX_CHAIN_SHOWN {
                    let cut = b - MAX_CHAIN_SHOWN;
                    if let Some(last) = hops.last_mut() {
                        let text =
                            format!("{cut} more names before the blocked one are not listed");
                        last.note = Some(match last.note.take() {
                            Some(n) => format!("{n}; {text}"),
                            None => text,
                        });
                    }
                }
                hops.push(blocking);
                if hops.len() < total {
                    notes.push(format!(
                        "the answer points to {total} names; {} are listed, up to the blocked one",
                        hops.len()
                    ));
                }
            }
            _ => {
                hops.truncate(MAX_CHAIN_SHOWN);
                notes.push(format!(
                    "the answer points to {total} names; the first {MAX_CHAIN_SHOWN} are listed"
                ));
            }
        }
    }
    if walk.unreadable {
        notes.push(
            "the cached answer is cut short: only the names before the cut are listed".into(),
        );
    }
    if walk.more {
        notes.push(format!(
            "the answer has more than {MAX_CHAIN_SCAN} CNAME records; only the first {MAX_CHAIN_SCAN} are decided here"
        ));
    }
    e.chain = hops;
    if !notes.is_empty() {
        e.chain_note = Some(notes.join("; "));
    }
    blocked_at
}

/// REQ: FLT-007 (ADR-291) — decides each CNAME target of `wire`, as `Pipeline::cname_block` does
/// (the agreement test `flt_007_explain_chain_agrees_with_cname_block` holds the two together): in
/// answer order, a quick rule first (a quick block does not apply while the group is paused), then
/// the lists, with the queried type; while blocking is paused no list decides and the walk ends;
/// the first block wins and the names after it are not decided. List lines are read from disk
/// only for the blocking name.
fn walk_chain(
    cx: &ChainCx<'_>,
    wire: &[u8],
    source: &impl Fn(&str) -> Option<Vec<u8>>,
) -> ChainWalk {
    const AFTER_BLOCK: &str = "an earlier name already blocks the answer";
    const PAUSED: &str = "blocking is paused for this group";
    let mut out = ChainWalk::default();
    let Ok(iter) = records(wire) else {
        out.unreadable = true;
        return out;
    };
    let mut owner = NameBuf::default();
    let mut target = NameBuf::default();
    let mut scratch = Scratch::default();
    // Why the names from here on are not decided.
    let mut stopped: Option<&'static str> = None;
    for r in iter {
        let Ok(r) = r else {
            out.unreadable = true;
            break;
        };
        if r.section != Section::Answer || r.rtype != rtype::CNAME {
            continue;
        }
        if read_name(wire, r.rdata_off, &mut target).is_err() {
            continue;
        }
        if out.hops.len() >= MAX_CHAIN_SCAN {
            out.more = true;
            break;
        }
        let mut hop = ChainHop {
            name: if read_name(wire, r.name_off, &mut owner).is_ok() {
                owner.display().to_string()
            } else {
                ".".to_owned()
            },
            target: target.display().to_string(),
            outcome: HopOutcome::Resolved,
            list: None,
            rule: None,
            note: None,
        };
        if let Some(why) = stopped {
            hop.outcome = HopOutcome::NotChecked;
            hop.note = Some(why.to_owned());
            out.hops.push(hop);
            continue;
        }
        let wire_name = target.as_wire();
        // REQ: FLT-005 (ADR-067) — quick rules decide CNAME targets too, before the lists.
        if !cx.policy.quick.is_empty()
            && let Some(QuickDecision { allow, desc, .. }) = quick_decision(
                cx.policy, wire_name, cx.ident, cx.client, cx.clients, cx.pause,
            )
        {
            hop.list = Some(format!("quick rule: {desc}"));
            hop.rule = Some("quick");
            if allow {
                hop.outcome = HopOutcome::Allowed;
            } else {
                hop.outcome = HopOutcome::Blocked;
                out.blocked = Some((out.hops.len(), format!("a quick rule ({desc})")));
                stopped = Some(AFTER_BLOCK);
            }
            out.hops.push(hop);
            continue;
        }
        let Some(f) = cx.filter else {
            out.hops.push(hop);
            continue;
        };
        if cx.pause.is_paused(&cx.group.name, unix_now) {
            hop.outcome = HopOutcome::NotChecked;
            hop.note = Some(PAUSED.to_owned());
            stopped = Some(PAUSED);
            out.hops.push(hop);
            continue;
        }
        let Some(verdict) = list_verdict(cx, f, wire_name, &mut scratch, source) else {
            out.hops.push(hop);
            continue;
        };
        hop.rule = Some(verdict.rule);
        hop.note = verdict.note;
        hop.list = Some(verdict.list.clone());
        if verdict.block {
            hop.outcome = HopOutcome::Blocked;
            out.blocked = Some((out.hops.len(), format!("list {}", verdict.list)));
            stopped = Some(AFTER_BLOCK);
        } else {
            hop.outcome = HopOutcome::Allowed;
        }
        out.hops.push(hop);
    }
    out
}

/// What the lists say of a CNAME target.
struct ListVerdict {
    /// A block (else an allow).
    block: bool,
    list: String,
    /// `domain`, `modifier` or `regex`.
    rule: &'static str,
    /// The listed name and, for a block, its line.
    note: Option<String>,
}

/// REQ: FLT-007, FLT-013 (ADR-291) — the lists' decision for the CNAME target `target` (wire format),
/// as `Pipeline::decide_for` takes it (`Matcher::decide`), or `None` when no rule applies. The
/// lines of a list are read from its source only for a block (`source`).
fn list_verdict(
    cx: &ChainCx<'_>,
    state: &FilterState,
    target: &[u8],
    scratch: &mut Scratch,
    source: &impl Fn(&str) -> Option<Vec<u8>>,
) -> Option<ListVerdict> {
    let ctx = ClientCtx {
        ip: cx.client,
        name: cx.device,
        client_id: cx.client_id,
    };
    let mask = state.mask(cx.ident);
    let (decided, block) = match state.matcher.decide(target, cx.qtype, &ctx, mask, scratch) {
        Decision::None => return None,
        Decision::Allow(a) => (a, false),
        Decision::Block(a) => (a, true),
    };
    let rule = match decided.rule {
        RuleRef::Domain { .. } => "domain",
        RuleRef::ModRule { .. } => "modifier",
        RuleRef::Regex { .. } => "regex",
    };
    let list = state
        .matcher
        .snapshot()
        .and_then(|snap| snap.list_name(decided.list))
        .map_or_else(|| format!("#{}", decided.list), str::to_owned);
    let matches = state.matcher.matches(target, cx.qtype, &ctx, mask);
    let note = if block {
        rule_text(state, target, &matches, &decided, source)
    } else {
        rule_text(state, target, &matches, &decided, &|_: &str| None)
    };
    Some(ListVerdict {
        block,
        list,
        rule,
        note,
    })
}

/// REQ: FLT-013, FLT-007 (ADR-291) — the rule `decided` names, as a short text: the listed name
/// and what it covers, and the first line in the list's source when `source` has it.
fn rule_text(
    state: &FilterState,
    name: &[u8],
    matches: &[telltale_filter::matcher::Match],
    decided: &Attribution,
    source: &impl Fn(&str) -> Option<Vec<u8>>,
) -> Option<String> {
    let explained = explain_rules(&state.matcher, name, matches, source);
    let rule = explained
        .rules
        .iter()
        .find(|rule| rule.winner && rule.list_id == decided.list)?;
    let what = match (&rule.name, rule.scope) {
        (Some(listed), Some(covers)) => format!("{listed} ({})", scope_text(covers)),
        (None, Some(covers)) => format!("modifier rule ({})", scope_text(covers)),
        _ => "regex".to_owned(),
    };
    Some(match rule.lines.first() {
        Some(line) => format!("{what}; {}:{} {}", rule.list, line.line, line.text),
        None => what,
    })
}

/// The quick rule deciding `name` for this client, as (allow, a description), or `None`. A
/// paused group gets no blocks from quick rules (the pipeline's rule).
/// REQ: FLT-005 (ADR-220) — the groups the request's client gets at each site a group's `nodes`
/// names, and at any other site, when they aren't the same everywhere (and nothing at all while no
/// group has `nodes`): what the Clients page, an agent and `explain` list when the site decides.
fn site_groups(
    own: &ClientTable,
    req: &Request<'_>,
    neighbors: &Neighbors,
    workloads: &Workloads,
) -> Vec<telltale_api::model::SiteGroups> {
    if !own.site_scoped() {
        return Vec::new();
    }
    let at: Vec<(Option<String>, Vec<String>)> = own
        .sites()
        .into_iter()
        .map(|s| Some(s.to_owned()))
        .chain([None])
        .map(|site| {
            // A site no group names is told by the empty one, which no selector matches.
            let t = own.at_site(site.as_deref().unwrap_or(""));
            let id = t.identify(req.client, req.client_id, None, neighbors, workloads);
            let names = t.group_names(id).iter().map(ToString::to_string).collect();
            (site, names)
        })
        .collect();
    if at.iter().all(|(_, g)| *g == at[0].1) {
        return Vec::new();
    }
    at.into_iter()
        .map(|(site, groups)| telltale_api::model::SiteGroups { site, groups })
        .collect()
}

fn quick_decision(
    policy: &crate::pipeline::Policy,
    name: &[u8],
    ident: telltale_policy::Identity,
    client: IpAddr,
    clients: &ClientTable,
    pause: &Pause,
) -> Option<QuickDecision> {
    use std::fmt::Write as _;
    let now = unix_now();
    let m = policy.quick.decide(
        name,
        ident,
        client,
        clients.group_ids(ident),
        i64::try_from(now).unwrap_or(i64::MAX),
    )?;
    if !m.allow && pause.is_paused(&clients.primary_group(ident).name, || now) {
        return None;
    }
    let r = policy.quick.rules().get(m.rule as usize)?;
    let mut desc = r.note.as_deref().unwrap_or(&r.domain).to_owned();
    if !r.targets.is_empty() {
        let _ = write!(desc, ", for {}", r.targets.join(", "));
    }
    if let Some(at) = r.expires {
        let left = at - i64::try_from(now).unwrap_or(0);
        let _ = write!(desc, ", ends in {} min", (left + 59) / 60);
    }
    Some(QuickDecision {
        allow: m.allow,
        rule: QuickRuleRef {
            id: r.id.to_string(),
            allow: r.allow,
            domain: r.domain.to_string(),
            note: r.note.as_deref().map(str::to_owned),
            targets: r.targets.iter().map(ToString::to_string).collect(),
            expires: r.expires,
        },
        desc,
    })
}

/// REQ: FLT-010 — why a block-everything schedule blocks the client's group right now, unless
/// blocking is paused: the pipeline's `schedule_block` decision.
fn schedule_reason<'a>(
    st: &'a State<'_>,
    clients: &ClientTable,
    ident: telltale_policy::Identity,
    group: &telltale_policy::Group,
) -> Option<&'a String> {
    let &g = clients.group_ids(ident).first()?;
    let (reason, _) = st.schedules.block_all.get(usize::from(g))?.as_ref()?;
    if st.pause.is_paused(&group.name, unix_now) {
        return None;
    }
    Some(reason)
}

/// REQ: DNS-010, DNS-018, FLT-010, FLT-013, FLT-005 (ADR-293) — a local answer that ends in a CNAME
/// to a name that is not local data: what happens to the target, decided by the pipeline's own
/// function (`local_chase_target`) and, for the target, in the pipeline's order: a quick rule, a
/// block-everything schedule, the lists, and then the route it is resolved by. The outcome stays
/// `local` (it is about the name asked, which is never filtered); the summary and `route` tell
/// the rest.
fn explain_chased(
    e: &mut Explanation,
    st: &State<'_>,
    cx: &ChainCx<'_>,
    q: &Query<'_>,
    groups: &[Box<str>],
    source: &impl Fn(&str) -> Option<Vec<u8>>,
    cached: CachedReader<'_>,
) {
    use crate::pipeline::chase::{Chased, local_chase_target};
    let router = &st.dynamic.router;
    let (target, special) = match local_chase_target(cx.policy, router, q, groups, cx.group) {
        Chased::No | Chased::Local => return,
        Chased::TooLong => {
            e.summary = "answered from local records, but the chain of CNAMEs is longer than 8 names, or passes back and forth between local sources: SERVFAIL".into();
            return;
        }
        Chased::Resolve { target, special } => (target, special),
    };
    // REQ: FLT-013 (ADR-293) — the target is a name the query log would hash at a privacy level
    // that hides names (the switch that hides a cached answer's chain): it is not named, and
    // neither is a rule that names it, nor the route that matched it.
    let hidden = match cached(None) {
        CachedAnswer::Hidden(why) => Some(why),
        _ => None,
    };
    let (t, head) = if let Some(why) = &hidden {
        (
            "the target".to_owned(),
            format!(
                "answered from local records: a CNAME to a name that is not local data ({why}). The name asked is not filtered; the target meets what a direct query for it would"
            ),
        )
    } else {
        let t = target.display().to_string();
        let head = format!(
            "answered from local records: a CNAME to {t}, which is not local data. The name asked is not filtered; {t} meets what a direct query for it would"
        );
        (t, head)
    };
    let wire = target.as_wire();
    let mut blocked: Option<String> = None;
    let quick = quick_decision(cx.policy, wire, cx.ident, cx.client, cx.clients, cx.pause);
    match quick.map(|q| (q.allow, q.desc)) {
        Some((true, desc)) if hidden.is_none() => e
            .notes
            .push(format!("{t} is allowed by a quick rule ({desc})")),
        Some((true, _)) => e.notes.push("the target is allowed by a quick rule".into()),
        Some((false, desc)) if hidden.is_none() => {
            blocked = Some(format!("blocked by a quick rule ({desc})"));
        }
        Some((false, _)) => blocked = Some("blocked by a quick rule".into()),
        None => {
            if let Some(reason) = schedule_reason(st, cx.clients, cx.ident, cx.group) {
                blocked = Some(reason.clone());
            } else if let Some(f) = cx.filter
                && !cx.pause.is_paused(&cx.group.name, unix_now)
                && let Some(v) = list_verdict(cx, f, wire, &mut Scratch::default(), source)
                && v.block
            {
                blocked = Some(format!("blocked by list {}", v.list));
            }
        }
    }
    if let Some(by) = blocked {
        e.summary = format!(
            "{head}: {by} for group {}, so the answer is {} and {t} is not resolved",
            cx.group.name,
            block_answer_text(cx.group.block.mode)
        );
        return;
    }
    // Where it is resolved: a route, as for any name.
    let mut buf = [0u8; 512];
    let tq = build_query(&mut buf, 0, &target, q.qtype, class::IN, true, None)
        .ok()
        .and_then(|n| parse_query(buf.get(..n)?).ok());
    let selection = tq
        .as_ref()
        .and_then(|tq| router.select(&Question::from_query(tq), groups));
    match selection {
        // REQ: DNS-019 (ADR-014, ADR-199) — a private reverse name, and `resolver.arpa`, stay local.
        Some(sel)
            if (special == Some(Special::PrivatePtr)
                && crate::pipeline::private_ptr_answered_here(Some(&sel)))
                || (special == Some(Special::LocallyServed)
                    && crate::pipeline::resolver_arpa_answered_here(Some(sel.suffix_labels))) =>
        {
            e.summary = format!(
                "{head}: not blocked, but it is a name that is answered here without forwarding (RFC 6303, RFC 9462)"
            );
        }
        Some(sel) => {
            e.summary = format!(
                "{head}: not blocked, so it is resolved like any name (upstream group {}) and its records follow the CNAME",
                sel.group.name
            );
            if hidden.is_none() {
                e.route = Some(RouteInfo {
                    group: sel.group.name.clone(),
                    routed: sel.routed,
                    source: route_source(&sel),
                });
            }
            // REQ: FLT-015 (ADR-328) — the filter meets the target's answer, by the target's name.
            target_answer_filter(e, cx, router, &target, hidden.is_some());
        }
        None => {
            e.summary = format!("{head}: no upstream group serves it, so the CNAME alone answers");
        }
    }
}

/// REQ: FLT-010 — a block-everything schedule that's on for the client's group decides
/// before the lists (the pipeline's `schedule_block`), unless blocking is paused. True if
/// the query is blocked by it.
fn schedule_block(
    e: &mut Explanation,
    st: &State<'_>,
    clients: &ClientTable,
    ident: telltale_policy::Identity,
    group: &telltale_policy::Group,
) -> bool {
    let Some(reason) = schedule_reason(st, clients, ident, group) else {
        return false;
    };
    e.outcome = Outcome::Blocked;
    // REQ: OBS-048 (ADR-308)
    e.decided_by = Some(DecidedBy::Schedule);
    e.summary = format!(
        "{reason} for group {}: answered {}",
        group.name,
        block_answer_text(group.block.mode)
    );
    e.block = Some(BlockInfo {
        list: reason.clone(),
        mode: group.block.mode,
        ttl: group.block.ttl,
        ede_code: group.block.ede_code,
    });
    if e.filter.is_some() {
        e.notes
            .push("a schedule decides before lists: the list matches below don't apply".into());
    }
    true
}

/// REQ: FLT-014 (T9.20), FLT-013 — a list's `$dnsrewrite` answer for this client wins over
/// blocking (the pipeline's `list_rewrite`: one function, `FilterState::list_rewrite`). True
/// if the query is answered by it; `to` is then the name it is rewritten to, when it is a CNAME.
fn list_rewrite_step(
    e: &mut Explanation,
    st: &State<'_>,
    q: &Query<'_>,
    ident: telltale_policy::Identity,
    req: &Request<'_>,
    to: &mut Option<NameBuf>,
) -> bool {
    use telltale_filter::rewrite::ListRewrite;
    let Some(f) = st.filter else { return false };
    let Some((rewrite, list)) = f.list_rewrite(
        q,
        |_| ident,
        req.client,
        req.client_id,
        st.pause,
        st.workloads,
    ) else {
        return false;
    };
    let list = f
        .matcher
        .snapshot()
        .and_then(|s| s.list_name(list))
        .unwrap_or("?");
    let by = format!("by a $dnsrewrite rule in list {list}, before blocking");
    // REQ: OBS-048 (ADR-308)
    e.decided_by = Some(DecidedBy::ListRewrite);
    match rewrite {
        ListRewrite::Rcode(rc) => {
            e.outcome = Outcome::Local;
            e.summary = format!("answered {} {by}", rcode_text(rc));
        }
        ListRewrite::Cname(target) => {
            *to = NameBuf::from_presentation(&target).ok();
            e.outcome = Outcome::Resolved;
            e.summary =
                format!("rewritten to CNAME {target} {by}; the target is resolved like any name");
        }
        ListRewrite::Addrs(ips) => {
            let ips: Vec<String> = ips.iter().map(ToString::to_string).collect();
            e.outcome = Outcome::Local;
            e.summary = format!("answered {} {by}", ips.join(", "));
        }
    }
    e.notes.push(
        "a list rewrite decides before blocking: the other list matches above don't apply".into(),
    );
    true
}

/// REQ: FLT-014 (T7.20), FLT-011 (T7.11), FLT-013 — the group's rewrite for the name, else
/// its safe-search target: the pipeline's own functions (`Group::rewrite_for`,
/// `Pipeline::safe_search_target`). True if the query is answered by one of them.
fn rewrite_step(e: &mut Explanation, q: &Query<'_>, group: &telltale_policy::Group) -> bool {
    match group.rewrite_for(&q.qname) {
        Some(RewriteTarget::Addr(ip)) => {
            e.outcome = Outcome::Local;
            e.summary = format!(
                "rewritten to {ip} for group {} ([[rewrite]]): answered locally (no data for other record types)",
                group.name
            );
            return true;
        }
        Some(RewriteTarget::Name(target)) => {
            e.outcome = Outcome::Resolved;
            e.summary = format!(
                "rewritten to CNAME {} for group {} ([[rewrite]]); the target is resolved like any name",
                target.display(),
                group.name
            );
            return true;
        }
        None => {}
    }
    if let Some(target) = Pipeline::safe_search_target(q, group) {
        e.outcome = Outcome::Resolved;
        e.summary = format!(
            "safe search for group {}: answered as CNAME {}, which is resolved like any name (HTTPS and SVCB get no data)",
            group.name,
            target.display()
        );
        return true;
    }
    false
}

fn rcode_text(rc: u16) -> String {
    match rc {
        rcode::NOERROR => "NOERROR with no records".to_owned(),
        rcode::NXDOMAIN => "NXDOMAIN".to_owned(),
        rcode::SERVFAIL => "SERVFAIL".to_owned(),
        rcode::REFUSED => "REFUSED".to_owned(),
        other => format!("rcode {other}"),
    }
}

/// `spec/03` §3 steps 2–5 (access, ANY, special names, local records and zones): the outcome
/// if one of them answers, else the special-name class to continue with. Rate limiting
/// depends on the moment, not the name, so it isn't explained. `forwarded`: a forwarder that may
/// ask sends the query (FLT-006), so `client` needn't be allowed.
pub(crate) fn answered_early(
    policy: &crate::pipeline::Policy,
    q: &telltale_proto::Query<'_>,
    client: IpAddr,
    forwarded: bool,
    groups: &[Box<str>],
) -> Result<Option<Special>, (Outcome, String)> {
    if !forwarded && !telltale_policy::is_allowed(&policy.allowed, client) {
        return Err((
            Outcome::Refused,
            format!("{client} is outside allowed_networks: REFUSED"),
        ));
    }
    if q.is_any() {
        return Err((
            Outcome::Special,
            "ANY queries get the minimal RFC 8482 answer".into(),
        ));
    }
    // REQ: DNS-019 (ADR-126)
    if q.is_zone_transfer() {
        return Err((
            Outcome::Special,
            "zone transfers (AXFR, IXFR) aren't served: REFUSED without forwarding".into(),
        ));
    }
    let special = telltale_policy::classify(q, &policy.special);
    let text = match special {
        Some(Special::Refused) => "special-use query: REFUSED without forwarding",
        Some(Special::Nxdomain) => "special-use name: NXDOMAIN without forwarding",
        Some(Special::Localhost) => "localhost: answered with loopback addresses",
        _ => {
            // Local records are authoritative.
            let mut out = [0u8; 4096];
            if policy.local.answer(q, &mut out, None).is_some() {
                return Err((Outcome::Local, "answered from local records".into()));
            }
            // REQ: DNS-018 — an authoritative zone this client's groups see answers before
            // any filtering (the pipeline's `zone_hit`).
            if let Some(z) = policy.zone_for(&q.qname, groups) {
                // REQ: DNS-023 (ADR-306) — fixed sentences, no object names.
                let state = z.state(&q.qname);
                let text = match (state, &z.live) {
                    (crate::pipeline::ZoneState::NotReady, _) => format!(
                        "the authoritative zone {} has not received its Kubernetes names yet: a name it does not hold gets SERVFAIL",
                        z.apex.display()
                    ),
                    (_, Some(slot)) if slot.is_cluster_name(&q.qname) => format!(
                        "answered from the authoritative zone {}: a name taken from Kubernetes routes (local data, never filtered)",
                        z.apex.display()
                    ),
                    _ => format!(
                        "answered from the authoritative zone {} (local data, never filtered)",
                        z.apex.display()
                    ),
                };
                return Err((Outcome::Local, text));
            }
            return Ok(special);
        }
    };
    Err((Outcome::Special, text.into()))
}

/// Sets the outcome from the winning rule and any pause. True if the query is blocked.
fn decide(
    e: &mut Explanation,
    winner: Option<(Tier, String)>,
    group: &telltale_policy::Group,
    pause: &Pause,
) -> bool {
    let now = unix_now();
    if pause.is_paused(&group.name, || now) {
        e.paused_until = pause
            .active(now)
            .into_iter()
            .filter(|(g, _)| g.as_deref().is_none_or(|g| *g == *group.name))
            .map(|(_, until)| until)
            .max();
    }
    match (winner, e.paused_until) {
        (Some((Tier::ImportantBlock | Tier::Block, list)), None) => {
            e.decided_by = Some(DecidedBy::List);
            e.outcome = Outcome::Blocked;
            e.summary = format!(
                "blocked by list {list} for group {}: answered {}",
                group.name,
                block_answer_text(group.block.mode)
            );
            e.block = Some(BlockInfo {
                list,
                mode: group.block.mode,
                ttl: group.block.ttl,
                ede_code: group.block.ede_code,
            });
            return true;
        }
        (Some((_, list)), None) => {
            e.decided_by = Some(DecidedBy::List);
            e.outcome = Outcome::Allowed;
            e.summary = format!("allowed by list {list}; resolved normally");
        }
        (Some(_), Some(_)) => {
            e.decided_by = Some(DecidedBy::Paused);
            e.summary = format!(
                "a rule matches, but blocking is paused for group {}; resolved normally",
                group.name
            );
        }
        (None, _) => {
            e.decided_by = Some(DecidedBy::NoRule);
            e.summary = "no rule applies; resolved normally".into();
        }
    }
    false
}
fn block_answer_text(mode: BlockMode) -> &'static str {
    match mode {
        BlockMode::NullIp => "0.0.0.0 / ::",
        BlockMode::Nxdomain => "NXDOMAIN",
        BlockMode::Nodata => "NODATA",
        BlockMode::Refused => "REFUSED",
        BlockMode::CustomIp => "the group's block_ips",
    }
}

/// `telltale explain`: explains a query offline, from the config and the data directory
/// (newest snapshot, stored list sources, and the kernel neighbor table).
pub(crate) fn run_cli(
    cfg: &telltale_config::Config,
    req: &Request<'_>,
    qtype_text: &str,
    json: bool,
    out: &mut dyn std::io::Write,
) -> Result<(), String> {
    let (router, policy) = crate::server::build_dynamic(cfg, None).map_err(|e| e.join("; "))?;
    let uses_macs = policy.clients.uses_macs();
    let pipeline = crate::pipeline::Pipeline::new(
        crate::pipeline::Settings::default(),
        std::sync::Arc::new(telltale_cache::Cache::new(
            telltale_cache::CachePolicy::default(),
        )),
        router,
        policy,
    );
    let matcher = crate::lists::newest_matcher(cfg)?;
    let snapshot_loaded = matcher.is_some();
    if let Some(m) = matcher {
        pipeline.set_filter(Some(std::sync::Arc::new(m)));
    }
    if uses_macs
        && req.mac.is_none()
        && let Ok(n) = telltale_net::neighbors()
    {
        pipeline
            .neighbors
            .replace(n.into_iter().map(|x| (x.ip, x.mac)));
    }
    let mut e = pipeline.explain(req, crate::lists::source_reader(cfg))?;
    if !snapshot_loaded && !cfg.list.is_empty() {
        e.notes.push(
            "no snapshot in the data directory: run `telltale lists fetch` and `telltale lists compile`, or start the server"
                .into(),
        );
    }
    let io = |err: std::io::Error| err.to_string();
    if json {
        let text = serde_json::to_string_pretty(&e).map_err(|err| err.to_string())?;
        return writeln!(out, "{text}").map_err(io);
    }
    // REQ: OBS-018 — the lists in shadow mode, marked in the rules.
    let shadow: Vec<&str> = cfg
        .list
        .iter()
        .filter(|l| l.mode == telltale_config::ListMode::Shadow)
        .map(|l| l.name.as_str())
        .collect();
    render(&e, qtype_text, &shadow, out).map_err(io)
}

fn tier_text(t: Tier) -> &'static str {
    match t {
        Tier::ImportantAllow => "allow!",
        Tier::ImportantBlock => "block!",
        Tier::Allow => "allow",
        Tier::Block => "block",
    }
}

/// Human-readable form of an explanation.
fn render(
    e: &Explanation,
    qtype: &str,
    shadow: &[&str],
    out: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    writeln!(
        out,
        "{} {} from {}",
        e.name,
        qtype.to_ascii_uppercase(),
        e.client.ip
    )?;
    let who = match (&e.client.device, &e.client.mac) {
        (Some(d), Some(m)) => format!("{d} ({m}, identified by {})", e.client.identified_by),
        (Some(d), None) => format!("{d} (identified by {})", e.client.identified_by),
        (None, _) => "unknown device".to_owned(),
    };
    writeln!(
        out,
        "client   {who}; groups: {}",
        e.client.groups.join(", ")
    )?;
    let outcome = match e.outcome {
        Outcome::Refused => "REFUSED",
        Outcome::Special => "SPECIAL",
        Outcome::Local => "LOCAL",
        Outcome::Blocked => "BLOCKED",
        Outcome::Allowed => "ALLOWED",
        Outcome::Resolved => "RESOLVED",
    };
    writeln!(out, "outcome  {outcome}: {}", e.summary)?;
    if let Some(until) = e.paused_until {
        writeln!(
            out,
            "paused   blocking paused for {} more seconds",
            until.saturating_sub(unix_now())
        )?;
    }
    // REQ: OBS-048 (ADR-308) — a quick rule that decides is a starred line of its own.
    if let Some(q) = &e.deciding_rule {
        let who = if q.targets.is_empty() {
            "everyone".to_owned()
        } else {
            q.targets.join(", ")
        };
        writeln!(
            out,
            "quick    * {} {} for {who} ({}), decides before the lists",
            if q.allow { "allow" } else { "block" },
            q.domain,
            q.note.as_deref().unwrap_or(&q.id)
        )?;
    }
    if let Some(f) = &e.filter {
        match (f.snapshot, f.rules.is_empty()) {
            (Some(v), true) => writeln!(out, "rules    none match (snapshot {v})")?,
            (v, false) => {
                let v = v.map_or_else(String::new, |v| format!("snapshot {v}, "));
                writeln!(
                    out,
                    "rules    {v}in precedence order (* decides, = overridden: matches but is not applied, - list not used by this client, ~ shadow list: counted, never blocks)"
                )?;
                for r in &f.rules {
                    let mark = if overridden(e.decided_by, r) {
                        "="
                    } else if r.winner {
                        "*"
                    } else if shadow.contains(&r.list.as_str()) {
                        // REQ: OBS-018 — what the list would do, not what it does.
                        "~"
                    } else if r.enabled {
                        " "
                    } else {
                        "-"
                    };
                    let what = match (&r.name, r.scope) {
                        (Some(n), Some(s)) => format!("{n} ({})", scope_text(s)),
                        (None, Some(s)) => format!("modifier rule ({})", scope_text(s)),
                        _ => "regex".to_owned(),
                    };
                    writeln!(
                        out,
                        "  {mark} {:<6} {:<20} {what}",
                        tier_text(r.tier),
                        r.list
                    )?;
                    for l in &r.lines {
                        writeln!(out, "             {}:{}  {}", r.list, l.line, l.text)?;
                    }
                }
            }
            (None, true) => {}
        }
    }
    if let Some(r) = &e.route {
        // REQ: FLT-013, API-011 (ADR-199) — what chose the upstream group.
        let how = match r.source {
            "group_upstreams" => "the client group's own upstreams",
            "route" => "by [[route]]",
            _ => "default",
        };
        writeln!(out, "route    upstream group {} ({how})", r.group)?;
    }
    for n in &e.notes {
        writeln!(out, "note     {n}")?;
    }
    Ok(())
}

fn scope_text(s: telltale_filter::parse::Scope) -> &'static str {
    match s {
        telltale_filter::parse::Scope::Subtree => "and subdomains",
        telltale_filter::parse::Scope::Exact => "exact",
        telltale_filter::parse::Scope::Subdomains => "subdomains only",
    }
}

#[cfg(test)]
mod tests;
