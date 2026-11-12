// Run the production port probe and startup paths; replace platform boundaries only.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import net from 'node:net';
import { stripTypeScriptTypes } from 'node:module';
import { harness, flush } from './orchestrator-runtime-harness.mjs';

const base = new URL('../entry/src/main/ets/', import.meta.url);
function load(file, name, context) {
  const source = fs.readFileSync(new URL(file, base), 'utf8')
    .replace(/^import\b[\s\S]*?;\r?\n/gm, '').replace(/^export /gm, '');
  const result = vm.runInContext(stripTypeScriptTypes(`(()=>{${source}\nreturn ${name}})()`,
    {mode:'transform'}), context);
  context[name] = result; return result;
}
let passed = 0;
async function test(name, run) { await run(); passed++; console.log('PASS ' + name); }

await test('an accepting real listener is occupied even when a second listen would succeed', async () => {
  const listener = net.createServer(client => client.end());
  await new Promise(resolve => listener.listen(0, '127.0.0.1', resolve));
  let bindCalls = 0, clientCloses = 0;
  const context = vm.createContext({socket: {
    constructTCPSocketInstance() {
      const client = new net.Socket();
      return {
        connect({address, timeout}) { return new Promise((resolve, reject) => {
          client.once('error', reject); client.setTimeout(timeout, () => reject(Error('timeout')));
          client.connect(address.port, address.address, resolve);
        }); },
        async close() { clientCloses++; client.destroy(); }
      };
    },
    constructTCPSocketServerInstance() { bindCalls++; return {async listen(){}, async close(){}}; }
  }});
  try {
    const Probe = load('commons/services/LocalPortProbe.ets', 'LocalPortProbe', context);
    assert.equal(await Probe.isFree(listener.address().port), false);
    assert.equal(bindCalls, 0); assert.equal(clientCloses, 1);
  } finally { await new Promise(resolve => listener.close(resolve)); }
});

await test('refused connections still require a successful bind and both probe sockets close', async () => {
  let denied = false, closed = 0;
  const context = vm.createContext({socket: {
    constructTCPSocketInstance: () => ({async connect(){throw Error('refused');}, async close(){closed++;}}),
    constructTCPSocketServerInstance: () => ({async listen(){if(denied)throw Error('busy');}, async close(){closed++;}})
  }});
  const Probe = load('commons/services/LocalPortProbe.ets', 'LocalPortProbe', context);
  assert.equal(await Probe.isFree(19090), true); denied = true;
  assert.equal(await Probe.isFree(19090), false); assert.equal(closed, 4);
});

await test('headless port allocation avoids an isolated controller and never falls back to a busy port', async () => {
  const h = harness();
  try {
    const occupied = new Set([19090]);
    h.platform.socket = {
      constructTCPSocketInstance: () => ({async connect({address}){
        if(!occupied.has(address.port))throw Error('refused');
      }, async close(){}}),
      // Simulate the platform allowing a duplicate bind through address reuse.
      constructTCPSocketServerInstance: () => ({async listen(){}, async close(){}})
    };
    load('commons/services/LocalPortProbe.ets','LocalPortProbe',h.platform);
    assert.equal((await h.orch.pickPorts(9090)).apiPort, 29090);
    occupied.add(29090);
    await assert.rejects(h.orch.pickPorts(9090), /端口均被占用/);
  } finally { h.stop(); }
});

function startupFixture(probe) {
  const h = harness(); let confirmations = 0, launches = 0, resolvedNodes; const logStreams = [];
  h.orch.testCoreSubs = h.subs; h.orch.testCoreSettings = {};
  h.subs.nodes = [{server:'current.example'}, {server:'unrelated.example'}];
  h.subs.nodesOf = () => [h.subs.nodes[0]];
  h.platform.ProfileRepository.exists = () => false;
  h.platform.RuntimeConfigMode = {TEST:'test'};
  h.platform.RuntimeConfigBuilder = {
    async resolveSharedHosts(nodes){resolvedNodes = Array.from(nodes);return {};},
    proxyServerDomains: () => [], async buildRuntimeConfig(){return {yaml:'valid'};}
  };
  h.platform.DoHResolver = {lastReport:{queried:[],failed:[],resolved:[]}};
  h.platform.SubscriptionService.nodeSetFingerprint = () => 'fixture';
  h.platform.ensurePrivateDir = () => {};
  h.platform.privateFs.writePrivate = () => {};
  h.platform.SettingsService.flushNow = async () => {};
  h.platform.vpnExtension = {
    async stopVpnExtensionAbility(){},
    async startVpnExtensionAbility(){launches++;}
  };
  h.orch.pickPorts = async () => ({apiPort:29090,mixedPort:27890,dnsPort:21053});
  h.orch.hydrateAndBuildProfile = async () => ({});
  h.orch.prepareConfigYaml = async text => text;
  h.orch.isSmartModelReady = h.orch.isGeoipReady = h.orch.isRuleProviderReady = () => false;
  h.orch.clearStartError = () => {};
  h.orch.readStartError = () => '';
  h.orch.readStartOk = () => launches > 0;
  h.orch.isCoreAliveByHeartbeat = () => false;
  h.orch.api.probeController = async () => probe;
  h.orch.confirmProfileApplied = () => {confirmations++;};
  h.orch.startCoreLogStream = (...args) => { logStreams.push(args); };
  return Object.assign(h,{confirmations:()=>confirmations,launches:()=>launches,resolvedNodes:()=>resolvedNodes,
    logStreams:()=>logStreams});
}
// The harness stubs AppLogger.errText with String(), which renders an Error as "Error: <message>";
// production errText returns the bare message. Compare what the user would actually read.
const shownError = h => h.orch.latencyChannelError().replace(/^Error: /, '');
// Drive the fake clock: fire one-shot timers in order, advancing time by each delay.
async function drive(h, pending, maxSteps = 6000) {
  let done = false, result;
  pending.then(value => { done = true; result = value; });
  for (let i = 0; i < maxSteps && !done; i++) {
    await flush();
    if (done) break;
    const next = [...h.timers].find(([, timer]) => timer.once);
    if (!next) continue;
    h.timers.delete(next[0]); h.advance(next[1].delay); next[1].fn();
  }
  await flush();
  assert.equal(done, true, 'launch did not settle');
  return result;
}

await test('authenticated startup dispatches without a fixed warmup and resolves only its profile', async () => {
  const h = startupFixture({reachable:true,secretAccepted:true,httpCode:200});
  try {
    assert.equal(await h.orch.launchTestCore(), true, JSON.stringify(h.logs));
    assert.equal(h.confirmations(),1); assert.equal(h.launches(),1);
    assert.deepEqual(h.resolvedNodes(),[h.subs.nodes[0]]);
    assert.equal(h.timers.size,0,'an authenticated ready controller needs no artificial sleep');
    // The kernel log stream must attach to the test core's own controller port,
    // not the shared tunnel port (device 2026-11-11: empty "core log stream error").
    assert.deepEqual(h.logStreams().map(args => args[0]), [29090]);
  } finally { h.stop(); }
});

await test('start windows are derived from the kernel\'s own limits, never shorter than them', async () => {
  const context = vm.createContext({ Math });
  const P = load('commons/services/VpnRecoveryPolicy.ets',
    '({CORE_PROVIDER_FETCH_TIMEOUT_MS,CORE_PROVIDER_LOAD_PHASES,CORE_CONTROLLER_WAIT_MS,CORE_START_TIMEOUT_MS,CORE_READY_WAIT_MS})',
    context);
  const kernel = new URL('../../mihomo-build/mihomo-smart-462455136157a760937c666bba71afe33b1a809e/', import.meta.url);
  const vehicle = fs.readFileSync(new URL('component/resource/vehicle.go', kernel), 'utf8');
  const executor = fs.readFileSync(new URL('hub/executor/executor.go', kernel), 'utf8');
  const bridge = fs.readFileSync(new URL('bridge/bridge.go', kernel), 'utf8');
  const fetchSeconds = Number(/DefaultHttpTimeout = time\.Second \* (\d+)/.exec(vehicle)[1]);
  const controllerSeconds = Number(/controllerDeadline := time\.Now\(\)\.Add\((\d+) \* time\.Second\)/.exec(bridge)[1]);
  const phases = (executor.match(/^\tloadProvider\(cfg\.\w+\)$/gm) ?? []).length;
  assert.equal(P.CORE_PROVIDER_FETCH_TIMEOUT_MS, fetchSeconds * 1000);
  assert.equal(P.CORE_CONTROLLER_WAIT_MS, controllerSeconds * 1000);
  assert.equal(P.CORE_PROVIDER_LOAD_PHASES, phases);
  assert.ok(P.CORE_START_TIMEOUT_MS >= fetchSeconds * 1000 * phases + controllerSeconds * 1000);
  assert.ok(P.CORE_READY_WAIT_MS > P.CORE_START_TIMEOUT_MS, 'UI must outwait the extension so the real reason arrives first');
  const orch = fs.readFileSync(new URL('commons/services/ConnectionOrchestrator.ets', base), 'utf8');
  const ext = fs.readFileSync(new URL('vpnability/VpnExtensionAbility.ets', base), 'utf8');
  assert.match(orch, /const TEST_CORE_FLIGHT_TIMEOUT_MS = TEST_CORE_LAUNCH_PREP_MS \+ CORE_READY_WAIT_MS;/);
  assert.match(orch, /timeoutMs: TEST_CORE_FLIGHT_TIMEOUT_MS\b/);
  assert.equal((orch.match(/Date\.now\(\) \+ CORE_READY_WAIT_MS/g) ?? []).length, 2, 'test core and tunnel readiness share the window');
  assert.doesNotMatch(orch, /timeoutMs: \d+,|const deadline = Date\.now\(\) \+ (?:20000|30000);/);
  assert.doesNotMatch(ext, /const CORE_START_TIMEOUT_MS = \d+/);
});

await test('a kernel still loading rule providers at 30s is waited for, and the wait is explained', async () => {
  const h = startupFixture({reachable:true,secretAccepted:true,httpCode:200});
  try {
    const began = h.now(), readyAt = began + 30000; const hints = [];
    h.platform.RuntimeConfigBuilder.buildRuntimeConfig = async () => ({yaml:'valid', providerCount:14});
    h.orch.readStartOk = () => h.launches() > 0 && h.now() >= readyAt;
    h.orch.addListener(() => { hints.push(h.orch.startupHint()); });
    assert.equal(await drive(h, h.orch.launchTestCore()), true, JSON.stringify(h.logs.slice(-3)));
    assert.ok(h.now() - began >= 30000, 'device case: the old 15s/20s limits fired before this');
    assert.equal(h.confirmations(), 1);
    assert.ok(hints.some(text => /14/.test(text)), 'slow start must tell the UI what it is waiting for');
    assert.equal(h.orch.startupHint(), '', 'hint is cleared once the core is ready');
    assert.equal(hints[hints.length - 1], '');
  } finally { h.stop(); }
});

await test('a fast start with providers never shows the slow-start hint', async () => {
  const h = startupFixture({reachable:true,secretAccepted:true,httpCode:200});
  try {
    let notified = 0;
    h.platform.RuntimeConfigBuilder.buildRuntimeConfig = async () => ({yaml:'valid', providerCount:14});
    h.orch.addListener(() => { notified++; });
    assert.equal(await h.orch.launchTestCore(), true);
    assert.equal(notified, 0); assert.equal(h.orch.startupHint(), '');
  } finally { h.stop(); }
});

await test('a core that never reports gives up only after the kernel-derived window, with a reason', async () => {
  const h = startupFixture({reachable:true,secretAccepted:true,httpCode:200});
  try {
    const began = h.now();
    h.orch.readStartOk = () => false;
    assert.equal(await drive(h, h.orch.launchTestCore()), false);
    const waited = h.now() - began;
    assert.ok(waited >= h.platform.CORE_READY_WAIT_MS, `gave up after ${waited}ms`);
    assert.ok(waited < h.platform.CORE_READY_WAIT_MS + 2000, `overshot: ${waited}ms`);
    assert.match(h.orch.latencyChannelError(), /测速内核就绪超时\(\d+s\)/);
    assert.equal(h.orch.startupHint(), '');
  } finally { h.stop(); }
});

await test('an extension start error ends the wait immediately instead of running out the window', async () => {
  const h = startupFixture({reachable:true,secretAccepted:true,httpCode:200});
  try {
    const began = h.now(); let error = '';
    h.orch.readStartOk = () => false;
    h.orch.readStartError = () => error;
    const pending = h.orch.launchTestCore(); await flush();
    error = '测速内核启动失败: parse config: fixture';
    assert.equal(await drive(h, pending), false);
    assert.ok(h.now() - began < 2000);
    assert.match(h.orch.latencyChannelError(), /parse config: fixture/);
    // Device 2026-11-11: the UI showed "测速内核启动失败: 测速内核启动失败: …".
    assert.equal(shownError(h), '测速内核启动失败: parse config: fixture');
  } finally { h.stop(); }
});

await test('an unprefixed extension error still gets exactly one prefix', async () => {
  const h = startupFixture({reachable:true,secretAccepted:true,httpCode:200});
  try {
    h.orch.readStartOk = () => false;
    h.orch.readStartError = () => 'config file missing: fixture';
    assert.equal(await drive(h, h.orch.launchTestCore()), false);
    assert.equal(shownError(h), '测速内核启动失败: config file missing: fixture');
  } finally { h.stop(); }
});

// ── 2026-11-11 device: test → cold start → test again = "config file missing" ──────────
// The exiting extension deletes "its own" transient test config. With one shared file
// name that was the file the UI had just written for the next launch.
function raceFixture() {
  const h = startupFixture({reachable:true,secretAccepted:true,httpCode:200});
  const disk = new Set(), written = [], launched = [], sweeps = [];
  h.platform.privateFs.writePrivate = path => { written.push(path); disk.add(path); };
  h.platform.vpnExtension.startVpnExtensionAbility = async want => {
    launched.push(want.parameters.configPath); h.orch.readStartOk = () => true;
  };
  h.platform.removeTestConfigs = (dir, keep = '') => {
    sweeps.push({ keep, launchedBefore: launched.length });
    const gone = [];
    for (const path of [...disk]) {
      const name = path.slice(path.lastIndexOf('/') + 1);
      if (path.startsWith(dir + '/') && name !== keep && h.platform.isTestConfigFileName(name)) {
        disk.delete(path); gone.push(name);
      }
    }
    return gone;
  };
  h.orch.readStartOk = () => false;
  return Object.assign(h, { disk, written, launched, sweeps });
}

await test('every launch writes and hands over its own test config file', async () => {
  const h = raceFixture();
  try {
    assert.equal(await h.orch.launchTestCore(), true, JSON.stringify(h.logs.slice(-3)));
    h.orch.readStartOk = () => false;
    assert.equal(await h.orch.launchTestCore(), true);
    assert.equal(h.written.length, 2);
    assert.deepEqual(h.launched, h.written, 'the extension must be given the file that was just written');
    assert.notEqual(h.written[0], h.written[1], 'two launches must never share one file name');
    for (const path of h.written) {
      assert.match(path, /^\/sandbox\/mihomo_test_config\.[a-z0-9-]+\.yaml$/);
      assert.notEqual(path, '/sandbox/mihomo_test_config.yaml', 'the legacy shared name is what raced');
    }
  } finally { h.stop(); }
});

await test('an old extension deleting its own config on exit cannot take the new launch\'s config', async () => {
  const h = raceFixture();
  try {
    // Model the extension process faithfully: each instance remembers the path it was started
    // with (configPathForCleanup) and unlinks exactly that path when it is stopped — and, as on
    // the device, the stop lands AFTER the UI has already written the next launch's config.
    let liveInstancePath = '', exits = 0;
    h.platform.vpnExtension.stopVpnExtensionAbility = async () => {
      if (liveInstancePath.length > 0) { exits++; h.disk.delete(liveInstancePath); liveInstancePath = ''; }
    };
    h.platform.vpnExtension.startVpnExtensionAbility = async want => {
      const path = want.parameters.configPath;
      h.launched.push(path);
      // cshared_main.go TunBoxStart: os.Stat(path) fails → "config file missing".
      assert.ok(h.disk.has(path), 'config file missing: ' + path);
      liveInstancePath = path; h.orch.readStartOk = () => true;
    };
    assert.equal(await h.orch.launchTestCore(), true, JSON.stringify(h.logs.slice(-3)));
    // "cold start": the UI forgets everything, the extension keeps running with launch #1's file.
    assert.equal(await drive(h, h.orch.launchTestCore()), true, JSON.stringify(h.logs.slice(-3)));
    assert.equal(exits, 1, 'the previous instance did exit and did delete its own file');
    assert.equal(h.launched.length, 2);
    assert.equal(h.disk.has(h.launched[0]), false);
    assert.ok(h.disk.has(h.launched[1]), 'the new core\'s config survived the old instance\'s cleanup');
  } finally { h.stop(); }
});

await test('stale test configs are swept only once the new core is ready, keeping the live one', async () => {
  const h = raceFixture();
  try {
    const stale = ['/sandbox/mihomo_test_config.yaml', '/sandbox/' + h.platform.testConfigFileName('older')];
    for (const path of stale) h.disk.add(path);
    h.disk.add('/sandbox/mihomo_config.yaml');
    assert.equal(await h.orch.launchTestCore(), true);
    assert.equal(h.sweeps.length, 1);
    // Sweeping before the launch could delete a file a just-started extension has not read yet.
    assert.equal(h.sweeps[0].launchedBefore, 1, 'sweep must come after the extension was started and answered');
    assert.equal('/sandbox/' + h.sweeps[0].keep, h.written[0]);
    assert.ok(h.disk.has(h.written[0]), 'the running core\'s own config stays until that core exits');
    for (const path of stale) assert.equal(h.disk.has(path), false, path + ' holds a secret and must go');
    assert.ok(h.disk.has('/sandbox/mihomo_config.yaml'), 'the tunnel config is not a test config');
  } finally { h.stop(); }
});

await test('a launch that never becomes ready does not sweep anything', async () => {
  const h = raceFixture();
  try {
    h.platform.vpnExtension.startVpnExtensionAbility = async want => { h.launched.push(want.parameters.configPath); };
    h.orch.readStartError = () => h.launched.length > 0 ? 'config file missing: fixture' : '';
    assert.equal(await drive(h, h.orch.launchTestCore()), false);
    assert.equal(h.sweeps.length, 0);
  } finally { h.stop(); }
});

await test('test-config naming: one policy for the UI writer, the extension cleaner and the sweeper', async () => {
  const context = vm.createContext({});
  const P = load('commons/services/RuntimeFilePolicy.ets',
    '({testConfigFileName,isTestConfigFileName,isTestConfigPath,PRIVATE_TEST_CONFIG_FILE,PRIVATE_CONFIG_FILE})', context);
  assert.equal(P.PRIVATE_TEST_CONFIG_FILE, 'mihomo_test_config.yaml');
  assert.equal(P.testConfigFileName('mhw3k2a1-7-9zz'), 'mihomo_test_config.mhw3k2a1-7-9zz.yaml');
  assert.equal(P.testConfigFileName('A/../b c'), 'mihomo_test_config.abc.yaml', 'no path characters survive');
  assert.equal(P.testConfigFileName('../'), P.PRIVATE_TEST_CONFIG_FILE);
  for (const name of [P.PRIVATE_TEST_CONFIG_FILE, P.testConfigFileName('a-1'), P.testConfigFileName('x')]) {
    assert.equal(P.isTestConfigFileName(name), true, name);
    assert.equal(P.isTestConfigPath('/data/storage/el2/base/haps/entry/cache/' + name), true, name);
  }
  for (const name of [P.PRIVATE_CONFIG_FILE, 'mihomo_config.yaml.next', 'mihomo_config.yaml.lastgood',
    'mihomo_test_config.yaml.bak', 'mihomo_test_config..yaml', 'xmihomo_test_config.yaml', 'config.yaml']) {
    assert.equal(P.isTestConfigFileName(name), false, name);
    assert.equal(P.isTestConfigPath('/cache/' + name), false, name);
  }
  assert.equal(P.isTestConfigPath('/cache/mihomo_test_config.a.yaml/mihomo_config.yaml'), false);

  // The extension decides "is this mine to delete on exit" with the same policy.
  const ext = fs.readFileSync(new URL('vpnability/VpnExtensionAbility.ets', base), 'utf8');
  assert.match(ext, /private static isTransientConfig\(path: string\): boolean \{\s*return isTestConfigPath\(path\);/);
  assert.doesNotMatch(ext, /endsWith\('mihomo_test_config\.yaml'\)/);
  assert.doesNotMatch(ext, /`\$\{cacheDir\}\/mihomo_test_config\.yaml`/, 'param-loss recovery must not assume the shared name');
  assert.match(ext, /const testCfg = TunBoxVpnExtension\.newestTestConfig\(cacheDir\);/);
  const cleanup = ext.match(/private removePrivateConfig\(force: boolean\): void \{[\s\S]*?^  \}/m)[0];
  assert.equal((cleanup.match(/unlinkSync\(/g) ?? []).length, 1);
  assert.match(cleanup, /fs\.unlinkSync\(this\.configPathForCleanup\);/, 'an instance deletes only the path it was started with');
});

await test('the directory sweeper removes every test config except the one it is told to keep', async () => {
  const dir = '/cache', files = new Set(['mihomo_config.yaml', 'mihomo_config.yaml.next', 'mihomo_test_config.yaml',
    'mihomo_test_config.a-1.yaml', 'mihomo_test_config.b-2.yaml', 'vpn_start_ok.txt', 'locked']);
  const context = vm.createContext({});
  Object.assign(context, load('commons/services/RuntimeFilePolicy.ets',
    '({isTestConfigFileName,MAX_STATE_FILE_BYTES})', context));
  context.fs = {
    listFileSync(path) { if (path !== dir) throw Error('ENOENT'); return [...files]; },
    unlinkSync(path) {
      const name = path.slice(dir.length + 1);
      if (name === 'mihomo_test_config.b-2.yaml' && context.failB) throw Error('EBUSY');
      if (!files.delete(name)) throw Error('ENOENT');
    }
  };
  const removeTestConfigs = load('commons/services/PrivateFileStore.ets', 'removeTestConfigs', context);
  // Results come from the vm realm: copy before strict deep comparison.
  const sweep = (...args) => [...removeTestConfigs(...args)];
  assert.deepEqual(sweep('/missing'), [], 'an unreadable directory is not an error');
  context.failB = true;
  assert.deepEqual(sweep(dir, 'mihomo_test_config.a-1.yaml'), ['mihomo_test_config.yaml'], 'one failed delete does not stop the rest');
  context.failB = false;
  assert.deepEqual(sweep(dir, 'mihomo_test_config.a-1.yaml'), ['mihomo_test_config.b-2.yaml']);
  assert.deepEqual(sweep(dir), ['mihomo_test_config.a-1.yaml']);
  assert.deepEqual([...files].sort(), ['locked', 'mihomo_config.yaml', 'mihomo_config.yaml.next', 'vpn_start_ok.txt']);
});

for(const code of [401,403]) await test(`foreign controller HTTP ${code} fails immediately without applying the profile`, async () => {
  const h = startupFixture({reachable:true,secretAccepted:false,httpCode:code});
  try {
    assert.equal(await h.orch.launchTestCore(),false);
    assert.equal(h.confirmations(),0); assert.equal(h.timers.size,0);
    assert.ok(h.logs.some(args=>String(args[1]).includes('测速端口 29090')));
  } finally { h.stop(); }
});

await test('a known live extension still gets its exit grace before replacement', async () => {
  const h = startupFixture({reachable:true,secretAccepted:true,httpCode:200});
  try {
    h.orch.isCoreAliveByHeartbeat = () => true;
    const pending = h.orch.launchTestCore(); await flush();
    assert.equal(h.launches(),0);
    const grace = [...h.timers].find(([,timer])=>timer.delay === 600);
    assert.ok(grace); h.timers.delete(grace[0]); grace[1].fn();
    assert.equal(await pending,true);assert.equal(h.launches(),1);
  } finally {h.stop();}
});

await test('a reusable headless channel returns immediately and retains idle recycling', async () => {
  const h = harness();
  try {
    h.orch.state = h.ConnState.DISCONNECTED;
    h.orch.ensureTestCore = async () => true;
    h.orch.lastSettingsForLatency = async () => ({});
    const api = await h.orch.ensureLatencyApi(true);
    assert.equal(api,h.orch.api);
    assert.equal(h.timers.size,1);
    assert.equal([...h.timers.values()][0].delay,600000);
  } finally { h.stop(); }
});
console.log(`RESULT: ${passed} latency startup runtime checks passed`);
