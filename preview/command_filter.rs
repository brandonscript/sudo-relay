//! Optional restrictions on top of an existing command policy. No execution here.
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use sudo_relay::protocol::{Command, Spec};

// Missing field preserves existing policy. Explicit null is never an opt-out.
#[derive(Default, PartialEq, Eq)]
pub struct Filter(Option<Rules>);

impl<'de> Deserialize<'de> for Filter {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let rules = Rules::deserialize(d)?;
        rules.validate().map_err(serde::de::Error::custom)?;
        Ok(Self(Some(rules)))
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Rules {
    default: DefaultAction,
    allow: Vec<Rule>,
    deny: Vec<Rule>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum DefaultAction {
    Allow,
    Deny,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(tag = "match", rename_all = "snake_case", deny_unknown_fields)]
enum Rule {
    Argv { argv: Vec<String> },
    Executable { path: String },
    Under { directory: String },
}

fn clean(path: &str) -> bool {
    path.starts_with('/')
        && path[1..]
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
        && path.bytes().all(|b| (32..=126).contains(&b))
}

impl Rules {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.allow.len() + self.deny.len() <= 128,
            "too many command rules"
        );
        ensure!(
            self.default != DefaultAction::Allow || self.allow.is_empty(),
            "allow rules require default deny"
        );
        for rule in self.allow.iter().chain(&self.deny) {
            let path = match rule {
                Rule::Argv { argv } => {
                    ensure!(
                        argv.len() <= 256
                            && argv
                                .iter()
                                .all(|a| a.bytes().all(|b| (32..=126).contains(&b))),
                        "invalid literal arguments"
                    );
                    argv.first().context("empty argv rule")?
                }
                Rule::Executable { path } => path,
                Rule::Under { directory } => directory,
            };
            ensure!(
                clean(path),
                "expected normalized absolute executable or directory"
            );
        }
        Ok(())
    }
}

impl Rule {
    fn matches(&self, args: &[String]) -> bool {
        match self {
            Self::Argv { argv } => args == argv,
            Self::Executable { path } => &args[0] == path,
            Self::Under { directory } => args[0]
                .strip_prefix(directory)
                .is_some_and(|rest| rest.starts_with('/')),
        }
    }
}

impl Filter {
    pub fn check(&self, spec: &Spec) -> Result<()> {
        let Some(rules) = &self.0 else { return Ok(()) };
        spec.validate()?;
        ensure!(
            spec.env.is_empty(),
            "filtered commands require an empty environment"
        );
        let Command::Argv { argv } = &spec.command else {
            anyhow::bail!("filtered commands require argv")
        };
        ensure!(clean(&argv[0]), "expected normalized absolute executable");
        ensure!(
            !rules.deny.iter().any(|r| r.matches(argv)),
            "denied by destination rule"
        );
        ensure!(
            rules.default == DefaultAction::Allow || rules.allow.iter().any(|r| r.matches(argv)),
            "outside destination allowlist"
        );
        let resolved = sudo_relay::broker::protected_path(std::path::Path::new(&argv[0]), 0)?;
        ensure!(
            resolved.as_os_str() == argv[0].as_str(),
            "use the canonical executable path"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(argv: &[&str]) -> Spec {
        serde_json::from_value(json!({"command":{"kind":"argv","argv":argv}})).unwrap()
    }
    fn rules(allow: serde_json::Value, deny: serde_json::Value) -> Filter {
        serde_json::from_value(json!({"default":"deny","allow":allow,"deny":deny})).unwrap()
    }

    #[test]
    fn deny_wins_and_exact_means_every_argument() {
        let canonical = std::fs::canonicalize("/usr/bin/id").unwrap();
        let executable = canonical.to_str().unwrap();
        let exact = json!({"match":"argv","argv":[executable,"-u"]});
        let allow = rules(json!([exact]), json!([]));
        let id = spec(&[executable, "-u"]);
        allow.check(&id).unwrap();
        if executable != "/usr/bin/id" {
            let broad: Filter =
                serde_json::from_value(json!({"default":"allow","allow":[],"deny":[]})).unwrap();
            assert!(broad.check(&spec(&["/usr/bin/id", "-u"])).is_err());
        }
        for argv in [
            vec![executable],
            vec![executable, "-u", "root"],
            vec!["/usr/bin/env", "id", "-u"],
            vec!["/bin/sh", "-c", "id -u"],
        ] {
            assert!(allow.check(&spec(&argv)).is_err());
        }
        assert!(rules(
            json!([exact]),
            json!([{"match":"executable","path":executable}])
        )
        .check(&id)
        .is_err());
        let mut changed = id;
        changed.env.insert("LANG".into(), "C".into());
        assert!(allow.check(&changed).is_err());
    }

    #[test]
    fn directory_boundary_and_bad_paths() {
        let rule = Rule::Under {
            directory: "/usr/bin".into(),
        };
        assert!(rule.matches(&["/usr/bin/id".into()]));
        assert!(!rule.matches(&["/usr/binary/id".into()]));
        for name in [
            "id",
            "//usr/bin/id",
            "/usr/bin/../bin/id",
            "/usr/bin/./id",
            "/usr/bin/",
            "/",
        ] {
            assert!(!clean(name));
        }
    }

    #[test]
    fn empty_lists_and_invalid_configuration() {
        let id = spec(&["/usr/bin/id", "-u"]);
        assert!(rules(json!([]), json!([])).check(&id).is_err());
        let deny: Filter = serde_json::from_value(
            json!({"default":"allow","allow":[],"deny":[{"match":"under","directory":"/usr/bin"}]}),
        )
        .unwrap();
        assert!(deny.check(&id).is_err());
        for invalid in [
            json!(null),
            json!({}),
            json!({"default":"allow","allow":[{"match":"executable","path":"/usr/bin/id"}],"deny":[]}),
            json!({"default":"deny","allow":[{"match":"argv","argv":[]}],"deny":[]}),
            json!({"default":"deny","allow":[],"deny":[],"extra":true}),
        ] {
            assert!(serde_json::from_value::<Filter>(invalid).is_err());
        }
    }
}
