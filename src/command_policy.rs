//! A destination-wide ceiling, independent of origin, approver and platform limits.
use crate::{
    access::Access,
    approval_key::ApprovalKey,
    broker::{self, Broker, Config},
    protocol::{Command, Spec},
};
use anyhow::{ensure, Context, Result};
use rusqlite::{Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, io::Read, path::Path};

#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
enum Args {
    Exact(Vec<String>),
    Any(String),
}
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    command: String,
    args: Args,
}
impl Rule {
    fn covers(&self, other: &Rule) -> bool {
        self.command == other.command
            && (self.args == other.args || matches!(self.args, Args::Any(_)))
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    default: String,
    allow: Vec<Rule>,
    deny: Vec<Rule>,
}
impl Rules {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.default == "deny" && self.allow.len() + self.deny.len() <= 128,
            "expected default deny and up to 128 rules"
        );
        for list in [&self.allow, &self.deny] {
            let mut seen = HashSet::new();
            for r in list {
                let clean = |a: &str| a.bytes().all(|b| (32..=126).contains(&b));
                ensure!(
                    seen.insert(r)
                        && clean(&r.command)
                        && r.command.starts_with('/')
                        && r.command[1..]
                            .split('/')
                            .all(|x| !matches!(x, "" | "." | "..")),
                    "invalid or duplicate rule"
                );
                match &r.args {
                    Args::Exact(v) => ensure!(
                        v.len() < 256 && v.iter().all(|a| clean(a)),
                        "invalid arguments"
                    ),
                    Args::Any(s) => ensure!(s == "any", "use an array or any"),
                };
            }
        }
        Ok(())
    }
    fn restricts(&self, old: &Self) -> bool {
        self.allow
            .iter()
            .all(|a| old.allow.iter().any(|o| o.covers(a)))
            && old
                .deny
                .iter()
                .all(|d| self.deny.iter().any(|n| n.covers(d)))
    }
    fn check(&self, spec: &Spec) -> Result<()> {
        let Command::Argv { argv } = &spec.command else {
            anyhow::bail!("policy requires argv")
        };
        ensure!(
            spec.env.is_empty() && !argv.is_empty(),
            "policy requires an empty environment and an executable"
        );
        let actual = Rule {
            command: argv[0].clone(),
            args: Args::Exact(argv[1..].to_vec()),
        };
        ensure!(
            !self.deny.iter().any(|d| d.covers(&actual))
                && self.allow.iter().any(|a| a.covers(&actual)),
            "command blocked by policy"
        );
        Ok(())
    }
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Plan {
    machine_id: String,
    revision: u64,
    access_revision: u64,
    previous: String,
    issued: u64,
    rules: Rules,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Change {
    plan: Plan,
    device: String,
    signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    change: Change,
    time: u64,
    administrator: String,
    signer: String,
    grant_expires: Option<u64>,
}
fn canonical<T: Serialize>(x: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&serde_json::to_value(x)?)?)
}
fn hash(x: &impl Serialize) -> Result<String> {
    Ok(hex::encode(Sha256::digest(canonical(x)?)))
}
fn history(db: &Connection) -> Result<Vec<Entry>> {
    let mut stmt =
        db.prepare("SELECT revision,entry,digest FROM command_history ORDER BY revision")?;
    let mut cursor = stmt.query([])?;
    let mut prev = String::new();
    let mut entries = Vec::new();
    while let Some(row) = cursor.next()? {
        let item: Entry = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let plan = &item.change.plan;
        ensure!(
            u64::try_from(row.get::<_, i64>(0)?)? == entries.len() as u64 + 1
                && plan.revision == u64::try_from(row.get::<_, i64>(0)?)?
                && plan.previous == prev,
            "broken policy chain"
        );
        plan.rules.validate()?;
        prev = hash(&item)?;
        ensure!(prev == row.get::<_, String>(2)?, "policy history mismatch");
        entries.push(item);
    }
    let anchor: String = db.query_row(
        "SELECT COALESCE((SELECT id FROM audit WHERE event='command_policy_changed' ORDER BY seq DESC LIMIT 1),'')",
        [], |r| r.get(0))?;
    ensure!(anchor == prev, "policy history does not match broker audit");
    Ok(entries)
}
pub(crate) fn enforce(db: &Connection, spec: &Spec) -> Result<()> {
    if let Some(last) = history(db)?.last() {
        last.change.plan.rules.check(spec)?;
    }
    Ok(())
}
fn apply(db: &Connection, c: &Config, change: Change, admin: String, time: u64) -> Result<()> {
    let items = history(db)?;
    let prev = items.last();
    let p = &change.plan;
    let access = Access::current(db)?;
    ensure!(
        p.machine_id == c.machine_id
            && p.access_revision == access.as_ref().map_or(0, |a| a.revision)
            && p.revision == items.len() as u64 + 1
            && p.previous == prev.map(hash).transpose()?.unwrap_or_default(),
        "stale or wrong destination policy"
    );
    ensure!(
        p.issued <= time && time - p.issued < 600,
        "policy review expired"
    );
    p.rules.validate()?;
    for rule in p.rules.allow.iter().chain(&p.rules.deny) {
        let path = Path::new(&rule.command);
        ensure!(
            path.canonicalize()?.as_os_str() == path.as_os_str(),
            "use canonical paths for every rule"
        );
    }
    ensure!(
        prev.is_none_or(|e| e.change.plan.rules != p.rules),
        "policy unchanged"
    );
    let restrictive = prev.map_or(p.rules.allow.is_empty(), |e| {
        p.rules.restricts(&e.change.plan.rules)
    });
    let mut grant_expires = None;
    let signer = if restrictive {
        ensure!(
            change.signature.is_empty() && change.device.is_empty(),
            "unexpected signature"
        );
        String::new()
    } else {
        ensure!(
            change.device.len() <= 128
                && !change.device.is_empty()
                && change
                    .device
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric() || b"_-.".contains(&x)),
            "approving device required"
        );
        let public = if let Some(a) = access {
            let grant = a
                .approvers
                .into_iter()
                .find(|g| g.key_id == "human" && g.expires > time)
                .context("no active human approver")?;
            grant_expires = Some(grant.expires);
            grant.public_key
        } else {
            ensure!(
                !db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM revoked_keys WHERE id='human')",
                    [],
                    |r| r.get::<_, bool>(0)
                )?,
                "revoked approver"
            );
            String::from_utf8(broker::read_protected_file(
                &c.state_dir.join("keys/human.pub"),
                1024,
            )?)?
            .trim()
            .to_owned()
        };
        let key = ApprovalKey::parse(&public)?;
        ensure!(
            matches!(key, ApprovalKey::P256(_)),
            "hardware reviewer required"
        );
        let msg = message(p, &change.device)?;
        key.verify(&msg, &hex::decode(&change.signature)?)?;
        public
    };
    ensure!(!db.query_row("SELECT EXISTS(SELECT 1 FROM requests WHERE state IN ('consumed','running','uncertain'))",[],|r|r.get::<_,bool>(0))?,"reconcile outstanding commands before changing policy");
    Broker::retire_pending(db, "command-policy")?;
    let item = Entry {
        change,
        time,
        administrator: admin,
        signer,
        grant_expires,
    };
    db.execute(
        "INSERT INTO command_history(revision,entry,digest) VALUES(?1,?2,?3)",
        rusqlite::params![
            i64::try_from(item.change.plan.revision)?,
            serde_json::to_string(&item)?,
            hash(&item)?
        ],
    )?;
    db.execute(
        "INSERT INTO audit(time,id,event) VALUES(?1,?2,'command_policy_changed')",
        rusqlite::params![i64::try_from(time)?, hash(&item)?],
    )?;
    Ok(())
}
fn message(p: &Plan, device: &str) -> Result<Vec<u8>> {
    let mut data = b"sudo-relay/command-policy/v1\n".to_vec();
    data.extend(canonical(&serde_json::json!({"device":device,"plan":p}))?);
    Ok(data)
}
pub fn manage(c: &Config, action: &str) -> Result<()> {
    ensure!(
        unsafe { libc::getuid() == 0 && libc::geteuid() == 0 },
        "administrator required"
    );
    let change = if action == "policy-apply" {
        let mut data = Vec::new();
        std::io::stdin().take(65537).read_to_end(&mut data)?;
        ensure!(data.len() <= 65536, "oversized policy");
        Some(serde_json::from_slice::<Change>(&data)?)
    } else {
        ensure!(action == "policy-history", "invalid action");
        None
    };
    let mut db = Broker::open_database(c, false)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(change) = change {
        apply(
            &tx,
            c,
            change,
            std::env::var("SUDO_UID").unwrap_or_else(|_| "0".into()),
            broker::now(),
        )?;
    }
    let entries = history(&tx)?;
    for row in &entries {
        let change = &row.change;
        ensure!(
            change.plan.machine_id == c.machine_id,
            "history belongs to another destination"
        );
        if !change.signature.is_empty() {
            ApprovalKey::parse(&row.signer)?.verify(
                &message(&change.plan, &change.device)?,
                &hex::decode(&change.signature)?,
            )?;
        }
    }
    let revision = Access::current(&tx)?.map_or(0, |a| a.revision);
    tx.commit()?;
    println!(
        "{}",
        serde_json::json!({"machine_id":c.machine_id,"access_revision":revision,"entries":entries})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serde_json::json;
    #[test]
    fn canonical_mac_message() {
        let plan:Plan=serde_json::from_str(r#"{"access_revision":2,"issued":1700000000,"machine_id":"12345678-1234-4234-8234-123456789abc","previous":"","revision":1,"rules":{"allow":[{"args":["-u"],"command":"/usr/bin/id"}],"default":"deny","deny":[]}}"#).unwrap();
        assert_eq!(
            hash(&plan).unwrap(),
            "63f26161f52e7d7b2efb28e28803f0b9db1025115156473b3f2a07f9a5e46f85"
        );
        assert_eq!(
            hex::encode(Sha256::digest(message(&plan, "Mac").unwrap())),
            "be0877187dd897cff32f4f14a07a2c871122c887b3bba10808ad56fa424af231"
        );
    }
    #[test]
    fn signed_chain_restrict_replay_rollback_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let c = Config {
            machine_id: uuid::Uuid::new_v4().to_string(),
            agent_uid: 1,
            approver_uid: 2,
            socket_gid: 3,
            state_dir: dir.path().into(),
            socket: dir.path().join("run/broker.sock"),
            approval_ttl_secs: 60,
            max_execution_secs: 60,
        };
        let mut db = Broker::open_database(&c, true).unwrap();
        let db = db.transaction().unwrap();
        let key = SigningKey::from_slice(&[5; 32]).unwrap();
        let public = format!(
            "p256-sha256:{}",
            hex::encode(key.verifying_key().to_sec1_point(false).as_bytes())
        );
        let access = json!({"machine_id":c.machine_id,"revision":1,"origins":[{"name":"test","public_key":"a".repeat(64)}],"approvers":[{"key_id":"human","public_key":public,"scope":"id-only","expires":2000,"origins":["test"]}]});
        db.execute(
            "INSERT INTO access_history VALUES(1,?1)",
            [access.to_string()],
        )
        .unwrap();
        let path = Path::new("/usr/bin/id").canonicalize().unwrap();
        let rules:Rules=serde_json::from_value(json!({"default":"deny","allow":[{"command":path,"args":"any"}],"deny":[{"command":path,"args":["-g"]}]})).unwrap();
        let spec = |arg: &str| {
            serde_json::from_value::<Spec>(json!({"command":{"kind":"argv","argv":[path,arg]}}))
                .unwrap()
        };
        let make = |rules: Rules, signed: bool| {
            let log = history(&db).unwrap();
            let plan = Plan {
                machine_id: c.machine_id.clone(),
                revision: log.len() as u64 + 1,
                access_revision: 1,
                previous: log
                    .last()
                    .map(hash)
                    .transpose()
                    .unwrap()
                    .unwrap_or_default(),
                issued: 1000,
                rules,
            };
            let sig: Signature = key.sign(&message(&plan, "Mac").unwrap());
            Change {
                plan,
                device: if signed { "Mac".into() } else { String::new() },
                signature: if signed {
                    hex::encode(sig.to_der())
                } else {
                    String::new()
                },
            }
        };
        let put = |x| apply(&db, &c, x, "501".into(), 1001);
        assert!(put(make(rules.clone(), false)).is_err());
        let first = make(rules.clone(), true);
        let mut altered = first.clone();
        altered.plan.rules.deny.clear();
        assert!(put(altered).is_err());
        assert!(apply(&db, &c, first.clone(), "501".into(), 1600).is_err());
        db.execute(
            "INSERT INTO requests(id,envelope,state) VALUES('one','{}','pending')",
            [],
        )
        .unwrap();
        put(first.clone()).unwrap();
        assert_eq!(
            db.query_row("SELECT state FROM requests", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "cancelled"
        );
        assert!(put(first).is_err());
        enforce(&db, &spec("-u")).unwrap();
        assert!(enforce(&db, &spec("-g")).is_err());
        let mut narrower = rules.clone();
        narrower.allow[0].args = Args::Exact(vec!["-u".into()]);
        put(make(narrower, false)).unwrap();
        assert!(enforce(&db, &spec("-a")).is_err());
        assert!(put(make(rules.clone(), false)).is_err());
        db.execute("UPDATE requests SET state='running'", [])
            .unwrap();
        assert!(put(make(rules.clone(), true)).is_err());
        db.execute("UPDATE requests SET state='cancelled'", [])
            .unwrap();
        put(make(rules, true)).unwrap();
        assert_eq!(history(&db).unwrap().len(), 3);
        db.execute_batch("SAVEPOINT cut; DROP TRIGGER policy_no_delete; DELETE FROM command_history WHERE revision=3;").unwrap();
        assert!(history(&db).is_err());
        db.execute_batch("ROLLBACK TO cut; RELEASE cut;").unwrap();
        assert!(db.execute("DELETE FROM command_history", []).is_err());
        assert!(db
            .execute("UPDATE command_history SET digest='stale'", [])
            .is_err());
        db.execute_batch("DROP TRIGGER policy_immutable; UPDATE command_history SET digest='stale' WHERE revision=1;").unwrap();
        assert!(enforce(&db, &spec("-u")).is_err());
    }
}
