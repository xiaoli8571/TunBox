//! `concord -t -c <file>`: loads a profile without running it and prints, as JSON, what applying
//! it would warn about. Exits 0 when it loads and 1 when it does not, as mihomo's `-t`.

use std::process::ExitCode;

use serde_json::json;

pub const USAGE: &str = "\
Usage: concord -t -c <file> [--android] [--document]

  -c, --config <file>  The Clash profile to check
      --android        Check it as the Android build loads it
      --document       Also print the profile a host's apply would save, and its digest

Prints {\"warnings\": [{\"level\", \"code\", \"path\", \"message\"}]} when the profile loads,
with \"document\" and \"digest\" under --document, or {\"error\": \"...\"} and exit status 1 when
it does not; under --document a recipe that fails also says at which step in \"reason\" and
where in \"path\".
";

#[derive(Debug, PartialEq)]
pub struct Options {
    pub config: String,
    pub android: bool,
    pub document: bool,
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Options, &'static str> {
    let mut config = None;
    let mut android = false;
    let mut document = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => config = Some(args.next().ok_or("-c needs a value")?),
            "--android" => android = true,
            "--document" => document = true,
            _ => return Err("an argument -t does not take"),
        }
    }
    Ok(Options {
        config: config.ok_or("-t needs -c <file>")?,
        android,
        document,
    })
}

pub async fn run(options: Options) -> ExitCode {
    use concord_engine::ops::{LoadContext, check_config, check_document};
    let scope = concord_platform::CallerScope::Standalone;
    let context = LoadContext {
        home: None,
        platform: if options.android {
            concord_engine::Platform::Android
        } else {
            concord_engine::Platform::TARGET
        },
    };
    let checked = match options.document {
        true => check_document(scope, options.config, context)
            .await
            .map(|checked| {
                let (warnings, document) = (checked.warnings, checked.document);
                json!({ "warnings": warnings, "document": document, "digest": checked.digest })
            }),
        false => (check_config(scope, options.config, context).await)
            .map(|warnings| json!({ "warnings": warnings })),
    };
    match checked {
        Ok(printed) => {
            println!("{printed}");
            ExitCode::SUCCESS
        }
        Err(failure) if options.document => {
            println!("{}", refused(&failure));
            ExitCode::FAILURE
        }
        Err(failure) => {
            println!("{}", json!({ "error": failure.to_string() }));
            ExitCode::FAILURE
        }
    }
}

fn refused(failure: &concord_engine::Failure) -> serde_json::Value {
    let mut printed = json!({ "error": failure.to_string() });
    if let concord_engine::Failure::Compose(err) = failure {
        printed["reason"] = err.stage.code().into();
        if let Some(path) = &err.error.path {
            printed["path"] = path.as_str().into();
        }
    }
    printed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_check_needs_a_profile() {
        assert_eq!(
            parse(args(&["-c", "a.yaml", "--android"])),
            Ok(Options {
                config: "a.yaml".into(),
                android: true,
                document: false,
            })
        );
        assert!(
            parse(args(&["-c", "a.yaml", "--document"]))
                .unwrap()
                .document
        );
        assert!(parse(args(&[])).is_err());
        assert!(parse(args(&["-c"])).is_err());
        assert!(parse(args(&["-x"])).is_err());
    }
}
