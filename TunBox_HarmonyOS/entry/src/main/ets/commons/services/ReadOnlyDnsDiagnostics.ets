/** Display projections for mihomo hub/route/dns.go and meow-tunnel logs. */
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

  /** Match both legacy Mihomo dial warnings and Meow tunnel TCP/UDP dial errors. */
  static dialFailure(level: string, text: string): DialFailureEvidence | null {
    if (level !== 'warning') { return null; }
    const line = text.trim();
    const mihomo = /^\[(TCP|UDP)\] dial (.+?) --> (\S+:\d+) error: ([\s\S]+)$/.exec(line);
    if (mihomo !== null) {
      const evidence = new DialFailureEvidence();
      evidence.network = mihomo[1];
      // Keep adapter/rule/source verbatim rather than splitting free-form names and rule payloads.
      evidence.context = mihomo[2];
      evidence.target = mihomo[3];
      evidence.detail = mihomo[4];
      evidence.symptom = ReadOnlyDnsDiagnostics.explicitSymptom(evidence.detail);
      return evidence;
    }
    const meowTcp = /^([A-Za-z0-9]+) (\S+:\d+) dial error using ([^:]+): ([\s\S]+)$/.exec(line);
    if (meowTcp !== null) {
      const evidence = new DialFailureEvidence();
      evidence.network = 'TCP';
      evidence.context = meowTcp[1] + ' · ' + meowTcp[3].trim();
      evidence.target = meowTcp[2];
      evidence.detail = meowTcp[4];
      evidence.symptom = ReadOnlyDnsDiagnostics.explicitSymptom(evidence.detail);
      return evidence;
    }
    const meowUdp = /^UDP (?:dial|initial write) error for (\S+) -> (\S+:\d+): ([\s\S]+)$/.exec(line);
    if (meowUdp !== null) {
      const evidence = new DialFailureEvidence();
      evidence.network = 'UDP';
      evidence.context = meowUdp[1];
      evidence.target = meowUdp[2];
      evidence.detail = meowUdp[3];
      evidence.symptom = ReadOnlyDnsDiagnostics.explicitSymptom(evidence.detail);
      return evidence;
    }
    return null;
  }

  /** Only literal error evidence; the underlying cause is not established by a dial log. */
  private static explicitSymptom(detail: string): string {
    if (/(?:^|: )(?:all DNS requests failed(?:$|, first error: )|couldn't find ip$|all upstreams failed\b|DNS resolution failed\b|physical DNS\b.*failed|physical DNS returned no addresses)/.test(detail)) {
      return 'DNS 解析失败';
    }
    if (/(?:^|: )(?:i\/o timeout|context deadline exceeded)$/.test(detail)
      || /(?:^|: )(?:connect |dial )?timed out\b|deadline has elapsed/.test(detail)) {
      return '超时';
    }
    if (/(?:^|: )connection refused$/i.test(detail) || /\bConnection refused\b|\(os error 111\)/.test(detail)) {
      return '连接被拒绝';
    }
    return '未识别';
  }
}
