use concord_config::rule::parse_entry;

use super::list::ListCompiler;
use super::{CompileMode, Cx};
use crate::prog::Prog;
use crate::program::{CompileEnv, Demands};
use crate::ruleset::GeoFault;

pub(crate) struct Classical {
    pub(crate) prog: Prog,
    pub(crate) demands: Demands,
    pub(crate) count: usize,
    pub(crate) warnings: Vec<String>,
    pub(crate) geo_faults: Vec<GeoFault>,
}

pub(crate) fn compile_classical(
    entries: impl IntoIterator<Item = impl AsRef<str>>,
    env: &CompileEnv,
) -> Classical {
    let mut cx = Cx::new(env, CompileMode::Classical);
    let mut warnings = Vec::new();
    let mut geo_faults = Vec::new();
    let mut list = ListCompiler::new(&cx);
    for entry in entries {
        let entry = entry.as_ref();
        let rejected = match parse_entry(entry) {
            Ok(def) => match list.push(&mut cx, def) {
                Ok(()) => continue,
                Err(err) => {
                    if let Some(fault) = GeoFault::of(&err)
                        && !geo_faults.contains(&fault)
                    {
                        geo_faults.push(fault);
                    }
                    err.to_string()
                }
            },
            Err(err) => err.to_string(),
        };
        warnings.push(format!("parse classical rule [{entry}] error: {rejected}"));
    }
    let (prog, count) = match list.finish(&mut cx) {
        Ok(prog) => {
            let count = prog.table.len();
            (prog, count)
        }
        Err(err) => {
            warnings.push(format!("classical rule-set did not compile: {err}"));
            (Prog::default(), 0)
        }
    };
    Classical {
        prog,
        demands: cx.demands,
        count,
        warnings,
        geo_faults,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::Behavior;
    use crate::testkit::Kit;

    #[test]
    fn a_rejected_entry_keeps_no_provider_reference() {
        let kit = Kit::new();
        let names = kit.sets.declare("names", Behavior::Domain);
        let env = kit.env(8);
        let mut cx = Cx::new(&env, CompileMode::Classical);
        let mut list = ListCompiler::new(&cx);
        let held = Arc::strong_count(&names);
        for entry in [
            "AND,((RULE-SET,names),(SCRIPT,ads))",
            "OR,((DOMAIN,a.test),(RULE-SET,names),(RULE-SET,missing))",
        ] {
            assert!(list.push(&mut cx, parse_entry(entry).unwrap()).is_err());
            assert_eq!(Arc::strong_count(&names), held, "{entry}");
        }
        let kept = parse_entry("AND,((RULE-SET,names),(DOMAIN,a.test))").unwrap();
        assert!(list.push(&mut cx, kept).is_ok());
        assert_eq!(Arc::strong_count(&names), held + 1);
    }
}
