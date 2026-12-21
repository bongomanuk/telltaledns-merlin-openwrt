<script lang="ts">
  // REQ: FLT-005 (T6.12, ADR-067) — make a quick rule: allow or block a domain for a device,
  // a group, several devices/groups, or everyone, for a while or for good. Used in the query
  // log's "Why?" drawer (prefilled from the query) and on the Quick rules page.
  // REQ: FLT-005 (T20.1, ADR-162) — with `rule`, it edits that rule in place: the form starts
  // from the rule, saves under its ID (the rule keeps who made it and when), and the end time
  // stays as it was unless a new duration is picked. Pass a snapshot, not the live row: a list
  // that reloads must not reset what the person is typing.
  // REQ: FLT-005, FLT-017 (GitHub issue #73) — a rule can name a configured device, an IP, or a
  // CIDR, and nothing else: the names a router or a device gives an address (what the query log
  // shows for a device nobody named) are refused. So the "Why?" drawer fills in the configured
  // device the row is, else the address, and says what the log shows for it (never as the value). A
  // pod's address changes whenever it restarts: a Kubernetes workload an operator placed in a group
  // (a pod or namespace label, or a rule) starts as a rule for that group; any other starts from the
  // pod's address and points at "Add to group…", because the group it falls to is its network's (or
  // `default`) and a rule for that is a rule for every device there. A dry run as you change a
  // field shows a refusal before Save.
  // REQ: FLT-005, FLT-006 (ADR-183, GitHub issue #95) — a rule for an address stops matching when the
  // address changes, while a MAC that a router reports for this address alone follows the device: when
  // the Device field holds the bare address and such a MAC is known (`mac`, `macFrom`, `macShared`: the
  // naming dialog's own read), the form says so and opens the naming dialog; once the device is named,
  // the field holds its name.
  // REQ: FLT-018 (ADR-308) — 5 minutes is a choice; a rule that has an end shows it after Save with End now and the keep options,
  // which write the rule as it was saved (never the fields as they are by then); one rule id per attempt, so a retry replaces
  // instead of making a second rule; everyone with no end is said in words before Save.
  // REQ: FLT-005, OBS-001 (ADR-231, GitHub issue #133) — with `sharedAddress` (the query was of a device
  // recognized by client ID, so `address` is where its queries came from: a proxy's), the form starts for the
  // device by its name, says which address the queries came from, and warns when the Device field holds that
  // address: a rule for an address applies to every query from it.
  import { untrack } from 'svelte';
  import { api, ApiError, type S } from '../api';
  import { endsAt } from '../format';
  import { gitops, refreshGitops } from '../gitops.svelte';
  import { isNetworkKey, normMac, sameIp } from '../macKeys';
  import { currentMode } from '../mode.svelte';
  import ClientChip from './ClientChip.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import GitopsNotice from './GitopsNotice.svelte';
  import HelpButton from './HelpButton.svelte';
  import KeepInGit from './KeepInGit.svelte';
  import SimulationCard from './SimulationCard.svelte';
  import { tk, tr, type Msg } from '../i18n';
  import T from '../i18n/T.svelte';
  const { t, m } = tr('quickRuleForm');
  // The words that the mute form and the quick rule form share are one message each.
  const { t: tc } = tr('common');

  let {
    domain = '',
    device = '',
    group = '',
    address = '',
    seenAs = '',
    workload = '',
    workloadFrom = '',
    mac = '',
    macFrom = '',
    macShared = false,
    sharedAddress = false,
    known,
    startNote = '',
    rule,
    onsaved,
    onwrote,
    oncancel,
  }: {
    domain?: string;
    /** What the Device field starts with: the configured device the row is, else the address. */
    device?: string;
    group?: string;
    /** The address the query came from (the Why? drawer): the form says what it filled in. */
    address?: string;
    /** What the query log shows for the address when it is no configured device's name (a router's, mDNS, a peer's). */
    seenAs?: string;
    /** The Kubernetes workload the address is a pod of. */
    workload?: string;
    /** Where the workload's group came from (`pod_label`, `namespace_label`, `map`, `default_group`, `none`). */
    workloadFrom?: string;
    /** The MAC a device at the address could be named by (the identity's `recognition`), when the caller may read it. */
    mac?: string;
    /** Where `mac` comes from: `router` (this node's), `peer` (another full cluster member's), or `neighbor` (this server's table). */
    macFrom?: string;
    /** The MAC is reported at more than one address (an extender or a bridge shares it): it tells no device apart. */
    macShared?: boolean;
    /**
     * `address` is where several devices connect from (a proxy or a tunnel: the query was of a device recognized by
     * client ID): a rule for it applies to every query from it, so the form warns when the Device field holds it.
     */
    sharedAddress?: boolean;
    /** The configured devices, when the page has them already (the Why? drawer): the form doesn't ask again. */
    known?: S['ClientInfo'][];
    /** A Note to start with (a rule made from the chain says which name needed it). */
    startNote?: string;
    rule?: S['RuleInfo'];
    onsaved?: (message: string, keepInGit?: string) => void;
    /** REQ: FLT-018 (ADR-308) — a rule was written or ended (the query log's drawer asks Explain again). */
    onwrote?: (id: string, gone?: boolean, body?: S['RuleInput']) => void;
    oncancel?: () => void;
  } = $props();

  // One datalist per form: the page can hold the new-rule form and an edit form together.
  const listId = `quick-devices-${Math.random().toString(36).slice(2, 8)}`;
  // The check's note, which the Device field points at.
  const checkDomId = `${listId}-check`;

  /** A group an operator put the workload in. */
  const placedBy: Record<string, Msg> = {
    pod_label: m('set by a label on its pods'),
    namespace_label: m('set by a label on its namespace'),
    map: m('set by a rule'),
  };
  /** Where any other group of a workload comes from. */
  const otherGroup: Record<string, Msg> = {
    default_group: m('the default group for workloads'),
    none: m("its network's group"),
  };
  /** The words for a workload's group, whichever it is. */
  const origin = (from: string) =>
    Object.hasOwn(placedBy, from) ? tk(placedBy[from]) : Object.hasOwn(otherGroup, from) ? tk(otherGroup[from]) : t('its group');
  // What the log calls a pod is `namespace/kind/name`. When this node's explanation has no workload for
  // the row, that shape decides nothing about the rule (the field and the scope stay as they were);
  // it only changes the advice in the label, which is wrong for a pod: its address changes.
  const podLike = $derived(/^[^/\s]+\/[^/\s]+\/[^/\s]+$/.test(seenAs));
  // Only a group an operator placed the workload in starts a pod's rule, and never `default`: that is
  // every device nothing else claims. (`group` is today's group of the workload, not the row's.)
  const placed = $derived(!!workload && !!group && group !== 'default' && Object.hasOwn(placedBy, workloadFrom));
  // The naming dialog starts from the same MAC: a router's (this node's or a member's), at this address
  // alone. A MAC only this server's neighbor table holds isn't one other servers, Docker or Kubernetes
  // recognize the device by, and a shared one recognizes no device.
  const macHint = $derived(!rule && !!address && !workload && !!mac && (macFrom === 'router' || macFrom === 'peer') && !macShared);
  const advanced = $derived(currentMode() === 'advanced');
  let namer = $state<ReturnType<typeof ClientChip> | undefined>();

  let action = $state<'allow' | 'block'>('allow');
  let name = $state('');
  let scope = $state<'device' | 'group' | 'multiple' | 'everyone'>('device');
  let who = $state('');
  let whichGroup = $state('');
  let multiDevices = $state('');
  let multiGroups = $state<string[]>([]);
  let duration = $state('60');
  let customExpires = $state('');
  let customId = $state('');
  let note = $state('');
  let saving = $state(false);
  let error = $state<unknown>(null);
  /** What was saved: Keep and End now act on this, never on the fields as they are now. */
  let snap = $state<{ id: string; body: S['RuleInput']; text: string; ends: string | null; long: boolean; ended: boolean } | null>(null);
  let acting = $state(false);
  /** A rule saved earlier from this form that is still in force after a second save made another. */
  let earlier = $state(false);
  let attempt: { id: string; key: string } | null = null;
  let keepInGit = $state<string | null>(null);
  let groups = $state<S['GroupInfo'][]>([]);
  let devices = $state<S['ClientInfo'][]>([]);

  const parsedMultiDevices = $derived(
    multiDevices
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const multiGroupOptions = $derived([...new Set([...groups.map((g) => g.name), ...multiGroups])]);

  $effect(() => {
    if (rule) {
      action = rule.action === 'block' ? 'block' : 'allow';
      name = rule.domain;
      who = rule.devices[0] ?? '';
      whichGroup = rule.groups[0] ?? '';
      multiDevices = rule.devices.join('\n');
      multiGroups = [...rule.groups];
      const total = rule.devices.length + rule.groups.length;
      scope = total > 1 ? 'multiple' : rule.devices.length === 1 ? 'device' : rule.groups.length === 1 ? 'group' : 'everyone';
      note = rule.note ?? '';
      duration = rule.expires && (rule.expiresInSeconds ?? 0) > 0 ? 'keep' : 'always';
      customExpires = '';
      return;
    }
    name = domain;
    who = device;
    whichGroup = group;
    multiDevices = device;
    multiGroups = group ? [group] : [];
    // A pod starts as a rule for its group only where an operator placed the workload in one.
    // REQ: FLT-018 (ADR-308) — never everyone by fallback when the query has an address: a device is named first.
    scope = placed ? 'group' : device ? 'device' : group ? 'group' : address ? 'device' : 'everyone';
    note = startNote;
  });
  $effect(() => {
    void refreshGitops();
    api.groups().then((g) => (groups = g.items)).catch(() => {});
    if (!known) api.clients(false).then((c) => (devices = c.items)).catch(() => {});
  });

  const durations = [
    { v: '5', l: t('5 minutes') },
    { v: '30', l: t('30 minutes') },
    { v: '60', l: t('1 hour') },
    { v: '120', l: t('2 hours') },
    { v: 'today', l: t('Until midnight') },
    { v: '1440', l: t('1 day') },
    { v: 'custom', l: tc('Custom date & time…') },
    { v: 'always', l: t('Until I remove it') },
  ];
  /** An edit can keep the end time the rule has (a new duration counts from now). */
  const options = $derived(
    rule?.expires && (rule.expiresInSeconds ?? 0) > 0
      ? [{ v: 'keep', l: t('Keep the current end ({end})', { end: endsAt(rule.expires) }) }, ...durations]
      : durations,
  );

  /** Minutes until local midnight (at least 1). */
  function untilMidnight(): number {
    const now = new Date();
    const end = new Date(now);
    end.setHours(24, 0, 0, 0);
    return Math.max(1, Math.round((end.getTime() - now.getTime()) / 60000));
  }

  function parseCustomExpires(v: string): string | undefined {
    if (!v) return undefined;
    const ms = Date.parse(v);
    return Number.isNaN(ms) ? undefined : new Date(ms).toISOString();
  }

  const scopeReady = $derived(
    scope === 'device'
      ? who.trim() !== ''
      : scope === 'group'
        ? whichGroup !== ''
        : scope === 'multiple'
          ? parsedMultiDevices.length > 0 || multiGroups.length > 0
          : true,
  );
  const durationReady = $derived(duration !== 'custom' || parseCustomExpires(customExpires) !== undefined);

  function ruleBody(): S['RuleInput'] {
    const open = duration === 'always' || duration === 'keep' || duration === 'custom';
    const forMinutes = open ? undefined : duration === 'today' ? untilMidnight() : Number(duration);
    const expires =
      duration === 'keep'
        ? (rule?.expires ?? undefined)
        : duration === 'custom'
          ? parseCustomExpires(customExpires)
          : undefined;
    return {
      action,
      domain: name.trim(),
      devices: scope === 'device' ? [who.trim()] : scope === 'multiple' ? parsedMultiDevices : [],
      groups: scope === 'group' ? [whichGroup] : scope === 'multiple' ? [...multiGroups] : [],
      expires,
      forMinutes,
      note: note.trim() || undefined,
    };
  }

  /** REQ: OBS-024 — the rule as a dry run, replayed over the query log (nothing is saved). */
  async function simulateRule(): Promise<S['Simulation'] | null | undefined> {
    // An edit is simulated under its own ID, so it replaces the rule instead of joining it.
    const c = await api.putRule(rule?.id ?? (customId.trim() || `r-sim-${Date.now().toString(36)}`), ruleBody(), true, 'true');
    return c.simulation;
  }

  // The check as you type: the rule as a dry run, once what it names has settled, so a refusal (a
  // device a rule can't name) shows before Save, with what to do. Only a refusal of the rule
  // itself shows (422, 400); anything else waits for Save, which shows it too. Nothing is saved:
  // a new rule is checked under an ID of its own that is never stored. No check runs until the
  // person changes a field: what the form was filled in with is valid by construction, and a check
  // takes a place among the configuration changes and a full validation on the node.
  const checkId = `r-check-${Math.random().toString(36).slice(2, 8)}`;
  let checkError = $state<unknown>(null);
  let checkSeq = 0;
  let touched = $state(false);
  const touch = () => (touched = true);
  function onScopeChange() {
    touch();
    if (scope === 'multiple') {
      if (!multiDevices.trim() && who.trim()) multiDevices = who.trim();
      if (multiGroups.length === 0 && whichGroup) multiGroups = [whichGroup];
    }
  }
  function toggleMultiGroup(g: string, on: boolean) {
    multiGroups = on ? [...multiGroups, g] : multiGroups.filter((x) => x !== g);
    touch();
  }
  /** The device named from the MAC hint, if one was. */
  let namedAs = $state('');
  /** The device was named from the MAC hint: the rule is for its name now (and is checked as any change is). */
  function named(n: string) {
    namedAs = n;
    who = n;
    touch();
  }
  // The Device field names a configured device the address is: the row's, or the one just named from the
  // MAC hint, so the form still says which device the address is after naming it.
  // A configured device whose keys are several, or a network, covers more than one address.
  const covers = $derived.by(() => {
    const d = (known ?? devices).find((x) => x.name === who.trim());
    return d && (d.match.length > 1 || d.match.some(isNetworkKey)) ? d.match : [];
  });
  const isDevice = $derived(!!who.trim() && ((device !== address && who.trim() === device) || (!!namedAs && who.trim() === namedAs)));
  $effect(() => {
    const ready = touched && name.trim() !== '' && scopeReady && durationReady;
    void action;
    void who;
    void whichGroup;
    void multiDevices;
    void multiGroups;
    void duration;
    void customExpires;
    const targetId = rule?.id ?? (customId.trim() || checkId);
    const mine = ++checkSeq;
    checkError = null;
    // A refusal at Save is about the values it was made with: a changed value clears it.
    if (touched) error = null;
    if (!ready) return;
    const body = untrack(ruleBody);
    const timer = setTimeout(() => {
      api
        .putRule(targetId, body, true)
        .then(() => {
          if (mine === checkSeq) checkError = null;
        })
        .catch((err) => {
          if (mine === checkSeq && err instanceof ApiError && (err.status === 422 || err.status === 400)) checkError = err;
        });
    }, 400);
    return () => clearTimeout(timer);
  });

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (gitops.locked || !gitops.known || !name.trim() || !scopeReady || !durationReady) return;
    saving = true;
    error = null;
    const prev = snap;
    snap = null;
    keepInGit = null;
    const body = ruleBody();
    // One rule id per attempt, tied to what it was made for: a retry of the same rule replaces it.
    const key = JSON.stringify(body) + customId;
    if (attempt?.key !== key) attempt = { id: rule?.id ?? (customId.trim() || `r-${Date.now().toString(36)}`), key };
    const id = attempt.id;
    try {
      const c = await api.putRule(id, body);
      attempt = null;
      const text = c.impact ?? t('Saved.');
      const ends = (c.after as { expires?: string | null } | null | undefined)?.expires ?? null;
      const minutes = body.forMinutes ?? (body.expires ? (Date.parse(body.expires) - Date.now()) / 60000 : Infinity);
      snap = { id, body, text, ends, long: minutes >= 60, ended: false };
      // Still in force: not ended by the person, and its own end (if it had one) not passed.
      earlier = !!prev && prev.id !== id && !prev.ended && (!prev.ends || Date.parse(prev.ends) > Date.now());
      keepInGit = c.keepInGit ?? null;
      onsaved?.(text, c.keepInGit ?? undefined);
      onwrote?.(id, false, body);
    } catch (err) {
      error = err;
    } finally {
      saving = false;
    }
  }

  /** End now, Keep for 1 hour, Keep until I remove it: the saved rule, written again or deleted. */
  async function change(how: 'end' | 'hour' | 'keep') {
    const s = snap;
    if (!s || acting) return;
    acting = true;
    error = null;
    try {
      if (how === 'end') {
        // A rule already ended or swept answers 404: it has ended all the same.
        await api.deleteRule(s.id).catch((err) => {
          if (!(err instanceof ApiError && err.status === 404)) throw err;
        });
        snap = { ...s, ended: true };
        onwrote?.(s.id, true, s.body);
      } else {
        const body = { ...s.body, expires: undefined, forMinutes: how === 'hour' ? 60 : undefined };
        const c = await api.putRule(s.id, body);
        snap = { ...s, body, text: c.impact ?? s.text, ends: (c.after as { expires?: string | null } | null | undefined)?.expires ?? null, long: how === 'hour' };
        onwrote?.(s.id, false, body);
      }
    } catch (err) {
      error = err;
    } finally {
      acting = false;
    }
  }
</script>

<form class="quick" onsubmit={save} data-testid={rule ? 'quick-rule-edit-form' : 'quick-rule-form'}>
  <GitopsNotice />
  <div class="row">
    <span class="seg" role="group" aria-label={t('Action')}>
      <button type="button" aria-pressed={action === 'allow'} onclick={() => (action = 'allow')}>{t('Allow')}</button>
      <button type="button" aria-pressed={action === 'block'} onclick={() => (action = 'block')}>{t('Block')}</button>
    </span>
    <input class="grow mono" aria-label={t('Domain')} placeholder={t('game.example.com')} bind:value={name} oninput={touch} required />
  </div>
  <div class="row">
    <label class="small">{t('For')}
      <select bind:value={scope} onchange={onScopeChange} aria-label={t('Applies to')}>
        <option value="device">{t('a device')}</option>
        <option value="group">{t('a group')}</option>
        <option value="multiple">{t('several devices or groups')}</option>
        <option value="everyone">{t('everyone')}</option>
      </select>
    </label>
    {#if scope === 'device'}
      <input
        aria-label={t('Device')}
        list={listId}
        placeholder={t('named device, IP, or network')}
        bind:value={who}
        oninput={touch}
        aria-invalid={checkError ? 'true' : undefined}
        aria-describedby={checkError ? checkDomId : undefined}
        required
      />
      <datalist id={listId}>{#each known ?? devices as d (d.name)}<option value={d.name}></option>{/each}</datalist>
    {:else if scope === 'group'}
      <select aria-label={t('Group')} bind:value={whichGroup} onchange={touch} required>
        {#each groups as g (g.name)}<option value={g.name} translate="no">{g.name}</option>{/each}
      </select>
    {/if}
    <label class="small">{t('for')}
      <select aria-label={t('Duration')} bind:value={duration} onchange={touch}>
        {#each options as d (d.v)}<option value={d.v}>{d.l}</option>{/each}
      </select>
    </label>
    {#if duration === 'custom'}
      <input type="datetime-local" aria-label={tc('End date and time')} bind:value={customExpires} oninput={touch} required />
    {/if}
  </div>
  {#if scope === 'multiple'}
    <div class="multi-scope" data-testid="quick-rule-multiple">
      <label class="field small">
        {tc('Devices (names, IPs or networks, one per line or comma-separated)')}
        <textarea
          rows="2"
          aria-label={tc('Devices (names, IPs or networks, one per line or comma-separated)')}
          placeholder={tc('e.g. kids-tablet, 192.168.1.30, 10.0.5.0/24')}
          bind:value={multiDevices}
          oninput={touch}
        ></textarea>
      </label>
      {#if multiGroupOptions.length > 0}
        <fieldset class="groups">
          <legend class="small">{t('Groups')}</legend>
          {#each multiGroupOptions as g (g)}
            <label class="small" translate="no">
              <input type="checkbox" checked={multiGroups.includes(g)} onchange={(e) => toggleMultiGroup(g, e.currentTarget.checked)} />
              {g}
            </label>
          {/each}
        </fieldset>
      {/if}
    </div>
  {/if}
  {#if advanced && !rule}
    <div class="row">
      <label class="small grow">{t('Rule ID')}
        <input class="grow" aria-label={t('Rule ID')} placeholder={t('auto-generated')} bind:value={customId} oninput={touch} />
      </label>
    </div>
  {/if}
  {#if scope === 'everyone' && duration === 'always'}
    <p class="notice warn small" role="status" data-testid="quick-rule-no-end">{t('This rule is for every device and has no end. End it from Quick rules.')}</p>
  {/if}
  <div class="row">
    <input class="grow" aria-label={t('Note')} placeholder={t('Note (optional), e.g. Mom\'s game')} bind:value={note} />
    <button class="primary" disabled={gitops.locked || !gitops.known || saving || !name.trim() || !scopeReady || !durationReady}>
      {saving ? t('Saving…') : rule ? t('Save changes') : t('Save rule')}
    </button>
    {#if rule}<button type="button" class="link" onclick={oncancel}>{t('Cancel')}</button>{/if}
  </div>
  {#if !rule && address}
    <!-- REQ: FLT-005, FLT-017 (issue #73) — what the form filled in, and what the log shows for it. The
         log's name is a label, said only as what the log shows (its source isn't known here). -->
    {#if scope === 'group' && workload}
      <p class="muted small seen" data-testid="quick-rule-seen-as">
        {#if whichGroup === group}
          <T
            ctx="quickRuleForm"
            msg={'<bdi>{workload}</bdi> is a Kubernetes workload and its pods come and go, so this rule is for its group, <bdi>{group}</bdi> ({origin}): every device in it. For one address instead, choose “a device”.'}
            params={{ workload, group: whichGroup, origin: origin(workloadFrom) }}>{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T
          >
        {:else if group}
          <T
            ctx="quickRuleForm"
            msg={'<bdi>{workload}</bdi> is a Kubernetes workload whose group is <bdi>{group}</bdi>. This rule is for <bdi>{which}</bdi>: every device in it.'}
            params={{ workload, group, which: whichGroup }}>{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T
          >
        {:else}
          <T ctx="quickRuleForm" msg={'This rule is for <bdi>{which}</bdi>: every device in it.'} params={{ which: whichGroup }}
            >{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T
          >
        {/if}
      </p>
    {:else if scope === 'device' && workload && who.trim() === address}
      <p class="muted small seen" data-testid="quick-rule-seen-as">
        <T ctx="quickRuleForm" msg={"{address} is one pod of <bdi>{workload}</bdi>, and a pod's address changes whenever it restarts."} params={{ address, workload }}
          >{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T
        >
        {#if placed}{t('For every pod, choose “a group”.')}{:else}{t('To cover all its pods, put the workload in a group first: click its name in the log, then Add to group…')}{/if}
      </p>
    {:else if scope === 'device' && isDevice}
      <p class="muted small seen" data-testid="quick-rule-seen-as">
        {#if covers.length && !sharedAddress}
          {#if covers.some(isNetworkKey)}
            <T ctx="quickRuleForm" msg={'{address} is part of the device “<bdi>{device}</bdi>” (covers a network).'} params={{ address, device: who.trim() }}>{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T>
          {:else}
            <T ctx="quickRuleForm" msg={'{address} is part of the device “<bdi>{device}</bdi>” (covers {n} addresses).'} params={{ address, device: who.trim(), n: covers.length }}>{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T>
          {/if}
        {:else if sharedAddress}
          <!-- REQ: FLT-005, OBS-001 (ADR-231) — the device has a client ID (the row doesn't say how this query was recognized): the rule follows the device, not the address. -->
          <T
            ctx="quickRuleForm"
            msg={'This query is shown as <bdi>{device}</bdi>, which has a client ID; the log has it from <bdi>{address}</bdi>. The rule follows the device wherever it connects from.'}
            params={{ device: who.trim(), address }}>{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T
          >
        {:else}
          <T ctx="quickRuleForm" msg={'{address} is your device “<bdi>{device}</bdi>”.'} params={{ address, device: who.trim() }}>{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T>
        {/if}
      </p>
    {:else if scope === 'device' && sharedAddress && sameIp(who, address)}
      <!-- REQ: FLT-005, OBS-001 (ADR-231) — a rule for an address applies to every query from it (matched by the transport
           peer), outranks a group and, at the same rank, an allow beats a block: for a proxy's address that is every device behind it. -->
      <p class="notice warn small seen" role="status" data-testid="quick-rule-shared-address">
        <T
          ctx="quickRuleForm"
          msg={'<bdi>{address}</bdi> may be where several devices connect from (a proxy or a tunnel). A rule for it applies to every query from it, whoever the device is. To make the rule for this device, use its name instead.'}
          params={{ address }}>{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T
        >
      </p>
    {:else if scope === 'device' && who.trim() === address}
      <p class="muted small seen" data-testid="quick-rule-seen-as">
        {#if seenAs && seenAs !== address}<T ctx="quickRuleForm" msg={'{address} (shown in the log as <bdi>{seen}</bdi>).'} params={{ address, seen: seenAs }}
            >{#snippet bdi(text: string)}<bdi translate="no">{text}</bdi>{/snippet}</T
          >{/if}
        {#if podLike}
          {t('This looks like a Kubernetes pod this node doesn\'t know about: a pod\'s address changes whenever it restarts, so use the group an operator placed it in, not the address.')}
        {:else}
          {t('A rule for an address stops matching when the address changes: reserve the address in your router, or name the device so you change one place, not every rule.')}
          {t('It applies to every device that connects from that address.')}<HelpButton id="device-name" />
        {/if}
      </p>
      {#if macHint && !podLike}
        <p class="muted small seen" data-testid="quick-rule-mac-hint">
          <T ctx="quickRuleForm" msg={"Your router reports this device's MAC address, <code>{mac}</code>: name the device by its MAC address to make rules follow it. The rule is then for its name."} params={{ mac: normMac(mac) }}
            >{#snippet code(text: string)}<code translate="no">{text}</code>{/snippet}</T
          >
          <button type="button" class="link" onclick={() => namer?.nameDevice()}>{t('Name this device…')}</button><HelpButton id="device-mac" />
        </p>
      {/if}
    {/if}
  {/if}
  <p class="muted small">
    {t('Includes subdomains. Decides before any list. Devices may keep an old answer for a few minutes.')}{#if rule} {t('Saving keeps who made the rule and when.')}{/if}
    {#if duration === '5' && action === 'allow'}{t('A device may keep an old answer for a minute or more, so a rule this short can end before it asks again.')}{/if}
  </p>
  <!-- A polite live region that stays in the page, so a refusal that comes and goes while someone types
       is announced once, and the Device field points at it while it is there. -->
  <div id={checkDomId} role="status" data-testid="quick-rule-check">{#if !error}<ErrorNote error={checkError} quiet />{/if}</div>
  <ErrorNote {error} />
  {#if snap && !rule}
    <div class="notice ok small" role="status" data-testid="quick-rule-saved">
      {snap.ended ? t('The rule has ended.') : snap.text}
      {#if snap.ends && !snap.ended}
        {t('Ends at {time}.', { time: endsAt(snap.ends) })}
        <span class="row">
          <button type="button" class="link" disabled={acting} onclick={() => change('end')}>{t('End now')}</button>
          {#if !snap.long}<button type="button" class="link" disabled={acting} onclick={() => change('hour')}>{t('Keep for 1 hour')}</button>{/if}
          <button type="button" class="link" disabled={acting} onclick={() => change('keep')}>{t('Keep until I remove it')}</button>
        </span>
      {/if}
      {#if earlier}<span class="muted" data-testid="quick-rule-earlier">{t('The rule saved before is still active. It is listed on Quick rules.')}</span>{/if}
    </div>
  {/if}
  {#if keepInGit && !rule}<KeepInGit toml={keepInGit} />{/if}
  {#if sharedAddress && scope === 'device' && isDevice}
    <!-- REQ: OBS-024, FLT-005 (ADR-231) — the simulation identifies each logged query by its address, so a rule for a device
         recognized by client ID would show no change under a form that does change what its next queries get: it isn't run. -->
    <p class="muted small" data-testid="quick-rule-not-simulated">
      {t("This rule isn't tried on the query log: the log's addresses don't say which queries came from this device, so the log can't show what the rule would have changed.")}
    </p>
  {:else if name.trim() && scopeReady && durationReady}<SimulationCard run={simulateRule} />{/if}
</form>
{#if macHint}
  <!-- The naming dialog the MAC hint opens: outside the rule's form, because it has a form of its own. -->
  <ClientChip bind:this={namer} ip={address} name={seenAs || null} chip={false} onchanged={named} />
{/if}

<style>
  .quick {
    display: grid;
    gap: 10px;
  }
  .row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .grow {
    flex: 1 1 200px;
  }
  label {
    display: inline-flex;
    gap: 6px;
    align-items: center;
  }
  .multi-scope {
    display: grid;
    gap: 8px;
  }
  .field {
    display: grid;
    gap: 4px;
    align-items: stretch;
  }
  .field textarea {
    font-family: var(--mono);
  }
  .groups {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 10px 8px;
    display: flex;
    flex-wrap: wrap;
    gap: 4px 16px;
  }
  /* A long name from a router or a device wraps instead of widening the drawer. */
  .seen {
    overflow-wrap: anywhere;
  }
</style>
