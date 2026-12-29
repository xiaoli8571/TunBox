use std::time::Instant;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::testkit::{Flow, Kit, defs};
use crate::{MatchCtx, RouteProgram, Step};

const RULES: usize = 2_000_000;

fn lines(rng: &mut StdRng) -> Vec<String> {
    let mut lines = Vec::with_capacity(RULES + 8);
    lines.push("PROCESS-NAME,never,X".to_string());
    for i in 0..RULES {
        let line = if i >= RULES * 3 / 4 {
            format!(
                "IP-CIDR,{}.{}.{}.0/24,T{}",
                rng.random_range(1..224),
                rng.random_range(0..256),
                rng.random_range(0..256),
                i % 5
            )
        } else {
            match i % 6 {
                0..=2 => format!("DOMAIN-SUFFIX,host{}.example{}.com,T{}", i, i % 977, i % 5),
                3 | 4 => format!("DOMAIN,www.site{i}.net,T{}", i % 5),
                _ => format!("DOMAIN-KEYWORD,kw{i}x,T{}", i % 5),
            }
        };
        lines.push(line);
    }
    lines.push("MATCH,FINAL".to_string());
    lines
}

fn sweep(program: &RouteProgram, kit: &Kit, flows: &[Flow]) -> Vec<u128> {
    let mut times = Vec::with_capacity(flows.len());
    for flow in flows {
        let meta = flow.meta();
        let mut state = concord_common::RouteState::seed(&meta.dst);
        let ctx = MatchCtx::new(&kit.geo);
        let started = Instant::now();
        let mut run = program.start();
        loop {
            match run.step(&meta, &state, &ctx) {
                Step::NeedIp => {
                    state.ip = flow.resolves_to;
                    state.ip_resolved = true;
                }
                Step::NeedProcess => state.process_looked_up = true,
                Step::NeedScript { id, .. } => state.scripts.push((id, false)),
                Step::Candidate { target: "PASS", .. } => run.skip(),
                Step::Candidate {
                    target: "PASS-RULE",
                    ..
                } => run.skip_pass_rule(),
                Step::Candidate { .. } => {
                    let _ = std::hint::black_box(run.finish());
                    break;
                }
                Step::Done => break,
            }
        }
        times.push(started.elapsed().as_nanos());
    }
    times.sort_unstable();
    times
}

fn sweep_mean_ns(program: &RouteProgram, kit: &Kit, flows: &[Flow], rounds: usize) -> f64 {
    let prepared: Vec<_> = flows
        .iter()
        .map(|flow| {
            let meta = flow.meta();
            let base = concord_common::RouteState::seed(&meta.dst);
            (meta, base, flow.resolves_to)
        })
        .collect();
    let ctx = MatchCtx::new(&kit.geo);
    let started = Instant::now();
    for _ in 0..rounds {
        for (meta, base, resolves_to) in &prepared {
            let mut state = base.clone();
            let mut run = program.start();
            loop {
                match run.step(meta, &state, &ctx) {
                    Step::NeedIp => {
                        state.ip = *resolves_to;
                        state.ip_resolved = true;
                    }
                    Step::NeedProcess => state.process_looked_up = true,
                    Step::NeedScript { id, .. } => state.scripts.push((id, false)),
                    Step::Candidate { target: "PASS", .. } => run.skip(),
                    Step::Candidate {
                        target: "PASS-RULE",
                        ..
                    } => run.skip_pass_rule(),
                    Step::Candidate { .. } => {
                        let _ = std::hint::black_box(run.finish());
                        break;
                    }
                    Step::Done => break,
                }
            }
        }
    }
    started.elapsed().as_nanos() as f64 / (prepared.len() * rounds) as f64
}

#[test]
#[ignore = "benchmark; run with --release -- --ignored --nocapture"]
fn two_million_rules() {
    let mut rng = StdRng::seed_from_u64(7);
    let text = lines(&mut rng);
    let parse_started = Instant::now();
    let rules = defs(&text.iter().map(String::as_str).collect::<Vec<_>>());
    let parse = parse_started.elapsed();
    let kit = Kit::new();
    let compile_started = Instant::now();
    let program = RouteProgram::compile(&rules, &Default::default(), &kit.env(8)).unwrap();
    let compile = compile_started.elapsed();
    println!(
        "rules {} parse {parse:?} compile {compile:?} memory {} MiB",
        program.len(),
        program.memory_estimate() >> 20
    );

    let mut flows = Vec::new();
    for i in 0..100_000usize {
        let mut flow = match i % 4 {
            0 => Flow::domain(Box::leak(
                format!("a.b.host{}.example{}.com", i * 6, (i * 6) % 977).into_boxed_str(),
            )),
            1 => Flow::domain(Box::leak(
                format!("www.site{}.net", i * 6 + 3).into_boxed_str(),
            )),
            2 => Flow::domain(Box::leak(format!("miss{i}.nowhere.test").into_boxed_str())),
            _ => Flow::ip(&format!(
                "{}.{}.{}.7",
                rng.random_range(1..224),
                rng.random_range(0..256),
                rng.random_range(0..256)
            )),
        };
        flow.resolves_to = Some(
            format!(
                "{}.{}.{}.9",
                rng.random_range(1..224),
                rng.random_range(0..256),
                rng.random_range(0..256)
            )
            .parse()
            .unwrap(),
        );
        flows.push(flow);
    }
    for stats in [false, true] {
        program.set_stats_enabled(stats);
        let times = sweep(&program, &kit, &flows);
        let mean_ns = sweep_mean_ns(&program, &kit, &flows, 20);
        let at = |q: f64| times[((times.len() as f64 * q) as usize).min(times.len() - 1)];
        println!(
            "stats={stats} memory={} MiB match ns: mean {mean_ns:.1} p50 {} p90 {} p99 {} p99.9 {} max {}",
            program.memory_estimate() >> 20,
            at(0.5),
            at(0.9),
            at(0.99),
            at(0.999),
            times[times.len() - 1]
        );
    }
}

fn url_pattern(i: usize) -> String {
    match i % 5 {
        0 => format!(r"^https?://([a-z0-9-]+\.)*ads{i}\.example\.com/"),
        1 => format!(r"/api/v\d+/track{i}\?"),
        2 => format!(r"(?i)\.example{i}\.net/.*\.(gif|png)$"),
        3 => format!(r"^https://cdn{i}\.test/(?!static/)"),
        _ => format!(r"/collect{i}/"),
    }
}

fn url_lines(rules: usize, interleaved: bool) -> Vec<String> {
    let mut lines = Vec::with_capacity(rules * 2 + 1);
    for i in 0..rules {
        if interleaved {
            lines.push(format!("DOMAIN-SUFFIX,site{i}.example.org,D"));
        }
        lines.push(format!("URL-REGEX,{},U{}", url_pattern(i), i % 3));
    }
    lines.push("MATCH,FINAL".to_string());
    lines
}

fn url_sweep(program: &RouteProgram, kit: &Kit, urls: &[String], rounds: usize) -> Vec<u128> {
    let mut times = Vec::with_capacity(urls.len() * rounds);
    for _ in 0..rounds {
        for url in urls {
            let meta = Flow::domain("www.unlisted.test").meta();
            let mut state = concord_common::RouteState::seed(&meta.dst);
            state.http = Some(std::sync::Arc::new(concord_common::HttpFacts {
                url: url.as_str().into(),
                host: "www.unlisted.test".into(),
                user_agent: None,
            }));
            let ctx = MatchCtx::new(&kit.geo);
            let started = Instant::now();
            let mut run = program.start();
            loop {
                match run.step(&meta, &state, &ctx) {
                    Step::NeedIp => state.ip_resolved = true,
                    Step::NeedProcess => state.process_looked_up = true,
                    Step::NeedScript { id, .. } => state.scripts.push((id, false)),
                    Step::Candidate { .. } | Step::Done => break,
                }
            }
            times.push(started.elapsed().as_nanos());
        }
    }
    times.sort_unstable();
    times
}

#[test]
#[ignore = "benchmark; run with --release -- --ignored --nocapture"]
fn url_rules() {
    let kit = Kit::new();
    let urls: Vec<String> = (0..64)
        .map(|i| format!("https://www.unlisted.test/path/{i}/page?q={i}&r=x"))
        .collect();
    for interleaved in [false, true] {
        for rules in [10, 100, 1000] {
            let text = url_lines(rules, interleaved);
            let defs = defs(&text.iter().map(String::as_str).collect::<Vec<_>>());
            let program = RouteProgram::compile(&defs, &Default::default(), &kit.env(8)).unwrap();
            for stats in [false, true] {
                program.set_stats_enabled(stats);
                url_sweep(&program, &kit, &urls, 2);
                let times = url_sweep(&program, &kit, &urls, 40);
                let at = |q: f64| times[((times.len() as f64 * q) as usize).min(times.len() - 1)];
                println!(
                    "url-rules stats={stats} interleaved={interleaved} n={rules} match ns: p50 {} p90 {} p99 {}",
                    at(0.5),
                    at(0.9),
                    at(0.99)
                );
            }
        }
    }
}

#[test]
#[ignore = "benchmark; run with --release -- --ignored --nocapture"]
fn eight_thread_match_contention() {
    use std::sync::{Arc, Barrier};

    let kit = Kit::new();
    let mut lines: Vec<String> = (0..64)
        .map(|i| format!("DOMAIN-SUFFIX,site{i}.example.test,P{}", i % 4))
        .collect();
    lines.push("MATCH,FINAL".to_string());
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let program = Arc::new(kit.compile(&refs, 8));
    let threads = 8usize;
    let iters = 200_000usize;
    for stats in [false, true] {
        program.set_stats_enabled(stats);
        let barrier = Arc::new(Barrier::new(threads));
        let started = Instant::now();
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let program = Arc::clone(&program);
                let geo = Arc::clone(&kit.geo);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let meta = Flow::domain("miss.nowhere.test").meta();
                    let state = concord_common::RouteState::seed(&meta.dst);
                    let ctx = MatchCtx::new(&geo);
                    barrier.wait();
                    let t0 = Instant::now();
                    for _ in 0..iters {
                        let mut run = program.start();
                        let _ = std::hint::black_box(run.step(&meta, &state, &ctx));
                    }
                    t0.elapsed()
                })
            })
            .collect();
        let mut max_elapsed = std::time::Duration::ZERO;
        for h in handles {
            max_elapsed = max_elapsed.max(h.join().unwrap());
        }
        let total_ops = (threads * iters) as f64;
        let ns_per_op = max_elapsed.as_nanos() as f64 / iters as f64;
        let mops = total_ops / max_elapsed.as_secs_f64() / 1e6;
        println!(
            "8-thread-match stats={stats} wall={:?} thread_max={:?} ns/op={ns_per_op:.1} Mops/s={mops:.2}",
            started.elapsed(),
            max_elapsed
        );
    }
}

#[test]
#[ignore = "benchmark; run with --release -- --ignored --nocapture"]
fn pass_and_sub_rules() {
    let kit = Kit::new();
    let mut lines: Vec<String> = Vec::with_capacity(1024);
    for i in 0..500 {
        lines.push(format!("DOMAIN-SUFFIX,d{i}.example.org,P{}", i % 4));
    }
    lines.push("DOMAIN,pass.example.org,PASS".to_string());
    lines.push("SUB-RULE,(DOMAIN-SUFFIX,sub.example.org),s1".to_string());
    for i in 500..1000 {
        lines.push(format!("DOMAIN-SUFFIX,d{i}.example.org,P{}", i % 4));
    }
    lines.push("MATCH,FINAL".to_string());
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let program = kit.compile_with(
        &refs,
        &[(
            "s1",
            &[
                "DOMAIN,hit.sub.example.org,SUBTARGET",
                "DOMAIN,pass.sub.example.org,PASS-RULE",
            ],
        )],
        8,
    );
    let flows: Vec<Flow> = (0..1000)
        .map(|i| match i % 4 {
            0 => Flow::domain("miss.nowhere.test"),
            1 => Flow::domain("pass.example.org"),
            2 => Flow::domain("hit.sub.example.org"),
            _ => Flow::domain("d750.example.org"),
        })
        .collect();
    for stats in [false, true] {
        program.set_stats_enabled(stats);
        let _ = sweep(&program, &kit, &flows);
        let times = sweep(&program, &kit, &flows);
        let mean_ns = sweep_mean_ns(&program, &kit, &flows, 20);
        let at = |q: f64| times[((times.len() as f64 * q) as usize).min(times.len() - 1)];
        println!(
            "pass-sub-rules stats={stats} match ns: mean {mean_ns:.1} p50 {} p90 {} p99 {}",
            at(0.5),
            at(0.9),
            at(0.99)
        );
    }
}
