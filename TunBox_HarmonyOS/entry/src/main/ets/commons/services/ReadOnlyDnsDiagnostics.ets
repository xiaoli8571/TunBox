/** Display projections for mihomo hub/route/dns.go and tunnel/tunnel.go. */
export interface DnsQueryAnswer {
  name: string;
  type: number;
  ttl: number;
  data: string;
}

export class DnsQueryResult {
  readonly rcode: number;
  readonly answers: DnsQueryAnswer[];

  constructor(rcode: number, answers: DnsQueryAnswer[]) {
    this.rcode = rcode;
    this.answers = answers;
  }
}

export class DialFailureEvidence {
  network: string = '';
  context: string = '';
  target: string = '';
  detail: string = '';
  symptom: string = '未识别';
}

export class ReadOnlyDnsDiagnostics {
  /** The controller supplies RCODE and resource records, not the selected upstream. */
  static parseQueryReply(body: string): DnsQueryResult | null {
    try {
      const json = JSON.parse(body) as Record<string, Object>;
      if (json === null || typeof json !== 'object' || Array.isArray(json)) { return null; }
      const rcode = json['Status'];
      if (typeof rcode !== 'number' || !Number.isInteger(rcode) || rcode < 0) { return null; }
      const raw = json['Answer'];
      const answers: DnsQueryAnswer[] = [];
      // queryDNS omits Answer when the message has no answer records.
      if (raw === undefined) { return new DnsQueryResult(rcode, answers); }
      if (!Array.isArray(raw)) { return null; }
      for (const record of raw as Object[]) {
        if (record === null || typeof record !== 'object' || Array.isArray(record)) { return null; }
        const rr = record as Record<string, Object>;
        const name = rr['name'];
        const type = rr['type'];
        const ttl = rr['TTL'];
        const data = rr['data'];
        if (typeof name !== 'string' || typeof type !== 'number' || !Number.isInteger(type) || type < 0 ||
          typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < 0 || typeof data !== 'string') {
          return null;
        }
        answers.push({ name, type, ttl, data });
      }
      return new DnsQueryResult(rcode, answers);
    } catch (e) {
      return null;
    }
  }

  /** Both logMetadataErr variants contain a destination host:port and literal error separator. */
  static dialFailure(level: string, text: string): DialFailureEvidence | null {
    if (level !== 'warning') { return null; }
    const matched = /^\[(TCP|UDP)\] dial (.+?) --> (\S+:\d+) error: ([\s\S]+)$/.exec(text.trim());
    if (matched === null) { return null; }
    const evidence = new DialFailureEvidence();
    evidence.network = matched[1];
    // Keep adapter/rule/source verbatim rather than splitting free-form names and rule payloads.
    evidence.context = matched[2];
    evidence.target = matched[3];
    evidence.detail = matched[4];
    evidence.symptom = ReadOnlyDnsDiagnostics.explicitSymptom(evidence.detail);
    return evidence;
  }

  /** Only literal error evidence; the underlying cause is not established by a dial log. */
  private static explicitSymptom(detail: string): string {
    if (/(?:^|: )(?:all DNS requests failed(?:$|, first error: )|couldn't find ip$)/.test(detail)) {
      return 'DNS 解析失败';
    }
    if (/(?:^|: )(?:i\/o timeout|context deadline exceeded)$/.test(detail)) { return '超时'; }
    if (/(?:^|: )connection refused$/.test(detail)) { return '连接被拒绝'; }
    return '未识别';
  }
}
