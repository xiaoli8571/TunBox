import { isBuiltinPolicy } from '../tunbox/CoreCatalogService';

/** Only native, same-profile static definitions can prove a rename or removal. */
export enum PreferredNodeRefreshStatus {
  UNCHANGED = 'unchanged',
  RESTORED = 'restored',
  UNCONFIRMED = 'unconfirmed',
  REMOVED = 'removed'
}

export class PreferredRefreshDecision {
  status: PreferredNodeRefreshStatus = PreferredNodeRefreshStatus.UNCONFIRMED;
  name: string = '';

  constructor(status: PreferredNodeRefreshStatus, name: string = '') {
    this.status = status;
    this.name = name;
  }
}

export class PreferredRefreshProfile {
  readonly revision: string;
  readonly digest: string;
  private readonly nodes: Map<string, Record<string, Object>> = new Map<string, Record<string, Object>>();
  private readonly groups: Map<string, Record<string, Object>> = new Map<string, Record<string, Object>>();
  private hasProviders: boolean = false;
  private clientFingerprint: string = '';

  private constructor(revision: string, digest: string) {
    this.revision = revision;
    this.digest = digest;
  }

  static fromNative(revision: string, digest: string, config: Record<string, Object>,
    proxyCount: number, groupCount: number): PreferredRefreshProfile | null {
    const view = new PreferredRefreshProfile(revision, digest);
    if (!PreferredRefreshProfile.readNamed(config['proxies'], proxyCount, view.nodes)
      || !PreferredRefreshProfile.readNamed(config['proxy-groups'], groupCount, view.groups)) { return null; }
    const providers = config['proxy-providers'];
    if (providers !== null && providers !== undefined) {
      const map = PreferredRefreshProfile.record(providers);
      if (map === null) { return null; }
      view.hasProviders = Object.keys(map).length > 0;
    }
    const fingerprint = config['global-client-fingerprint'];
    if (fingerprint !== undefined && fingerprint !== null && typeof fingerprint !== 'string') { return null; }
    view.clientFingerprint = typeof fingerprint === 'string' ? fingerprint : '';
    for (const name of view.groups.keys()) {
      if (view.nodes.has(name)) { return null; }
    }
    for (const name of view.nodes.keys()) {
      if (isBuiltinPolicy(name)) { return null; }
    }
    return view;
  }

  private static record(value: Object | null | undefined): Record<string, Object> | null {
    return value !== null && value !== undefined && typeof value === 'object' && !Array.isArray(value)
      ? value as Record<string, Object> : null;
  }

  private static readNamed(value: Object | null | undefined, count: number,
    rows: Map<string, Record<string, Object>>): boolean {
    if (value === null || value === undefined) { return count === 0; }
    if (!Array.isArray(value) || value.length !== count) { return false; }
    for (const item of value as Object[]) {
      const row = PreferredRefreshProfile.record(item);
      if (row === null) { return false; }
      const name = row['name'];
      const type = row['type'];
      if (typeof name !== 'string' || name.length === 0 || typeof type !== 'string'
        || type.length === 0 || rows.has(name)) { return false; }
      rows.set(name, row);
    }
    return true;
  }

  /** Check independent native name/type projection coverage; [] is not a populated inventory. */
  hasStaticNames(names: string[]): boolean {
    if (names.length !== this.nodes.size) { return false; }
    const seen: Set<string> = new Set<string>();
    for (const name of names) {
      if (seen.has(name) || !this.nodes.has(name)) { return false; }
      seen.add(name);
    }
    return true;
  }

  hasExplicitSelectorMember(group: string, name: string): boolean {
    const row = this.groups.get(group);
    if (row === undefined || row['type'] !== 'select') { return false; }
    const members = row['proxies'];
    return Array.isArray(members) && (members as Object[]).includes(name);
  }

  /** Read every nested option; never reduce credentials to presence or endpoint/name similarity. */
  private static comparable(value: Object | null | undefined, key: string): boolean {
    if (value === null || typeof value === 'boolean' || typeof value === 'string') { return true; }
    if (typeof value === 'number') {
      // ProfileBase crosses Go's JSON conversion and JS Number. Non-safe integers
      // and short-id numeric coercion cannot establish exact source equivalence.
      return key !== 'short-id' && Number.isSafeInteger(value);
    }
    if (Array.isArray(value)) {
      return (value as Object[]).every((item: Object): boolean => PreferredRefreshProfile.comparable(item, key));
    }
    const map = PreferredRefreshProfile.record(value);
    if (map === null) { return false; }
    return Object.keys(map).every((k: string): boolean => PreferredRefreshProfile.comparable(map[k], k));
  }

  private static transportComparable(row: Record<string, Object>): boolean {
    const type = row['type'];
    // A referenced upstream or a path-backed private credential is not contained in this map.
    if (row['dialer-proxy'] || row['certificate'] || row['private-key'] || type === 'ssh'
      || type === 'zerotier' || type === 'tailscale' || type === 'easytier') { return false; }
    const server = row['server'];
    const port = row['port'];
    return typeof server === 'string' && server.length > 0 && typeof port === 'number'
      && Number.isInteger(port) && port > 0 && port <= 65535 && PreferredRefreshProfile.comparable(row, '');
  }

  private static equal(a: Object | null | undefined, b: Object | null | undefined, node: boolean = false): boolean {
    if (a === b) { return true; }
    if (Array.isArray(a) || Array.isArray(b)) {
      if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) { return false; }
      const left = a as Object[];
      const right = b as Object[];
      return left.every((item: Object, i: number): boolean => PreferredRefreshProfile.equal(item, right[i]));
    }
    const left = PreferredRefreshProfile.record(a);
    const right = PreferredRefreshProfile.record(b);
    if (left === null || right === null) { return false; }
    const keys = Object.keys(left).filter((key: string): boolean => !node || key !== 'name').sort();
    const other = Object.keys(right).filter((key: string): boolean => !node || key !== 'name').sort();
    return keys.length === other.length && keys.every((key: string, i: number): boolean =>
      key === other[i] && PreferredRefreshProfile.equal(left[key], right[key]));
  }

  decide(next: PreferredRefreshProfile, oldName: string): PreferredRefreshDecision {
    const unknown = new PreferredRefreshDecision(PreferredNodeRefreshStatus.UNCONFIRMED);
    const old = this.nodes.get(oldName);
    if (old === undefined || !PreferredRefreshProfile.transportComparable(old)
      || this.clientFingerprint !== next.clientFingerprint) { return unknown; }
    const exact = next.nodes.get(oldName);
    if (exact !== undefined) {
      return PreferredRefreshProfile.transportComparable(exact) && PreferredRefreshProfile.equal(old, exact, true)
        ? new PreferredRefreshDecision(PreferredNodeRefreshStatus.UNCHANGED, oldName) : unknown;
    }
    if (this.hasProviders || next.hasProviders || next.groups.has(oldName)) { return unknown; }
    // Match one-to-one in both directions. Two old aliases are just as ambiguous
    // as two newly named candidates; a remaining alias is not a verified rename.
    for (const name of this.nodes.keys()) {
      const row = this.nodes.get(name);
      if (row === undefined || !PreferredRefreshProfile.comparable(row, '')) { return unknown; }
      if (name !== oldName && PreferredRefreshProfile.equal(old, row, true)) { return unknown; }
    }
    let renamed = '';
    for (const name of next.nodes.keys()) {
      const row = next.nodes.get(name);
      if (row === undefined || !PreferredRefreshProfile.comparable(row, '')) { return unknown; }
      if (!PreferredRefreshProfile.equal(old, row, true)) { continue; }
      if (renamed.length > 0) { return unknown; }
      renamed = name;
    }
    // If only the endpoint survives but its full definition changed, we cannot
    // distinguish a rename with new options/credentials from a different node.
    if (renamed.length === 0) {
      for (const name of next.nodes.keys()) {
        const row = next.nodes.get(name);
        if (row !== undefined && row['server'] === old['server'] && row['port'] === old['port']) { return unknown; }
      }
    }
    return renamed.length > 0 ? new PreferredRefreshDecision(PreferredNodeRefreshStatus.RESTORED, renamed)
      : new PreferredRefreshDecision(PreferredNodeRefreshStatus.REMOVED);
  }
}
