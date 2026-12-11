use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::{
    derive::{Generator, Scope, ScopeKind},
    envelope,
};

pub const SEED_NAME: &str = "seed";

#[derive(Eq, PartialEq)]
pub struct ScopeId {
    pub kind: ScopeKind,
    pub owner: String,
}

impl ScopeId {
    pub fn scope(&self) -> Scope<'_> {
        Scope {
            kind: self.kind,
            owner: &self.owner,
        }
    }
}

type Secrets = BTreeMap<String, Generator>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostDeclaration {
    hostname: String,
    master_recipients: Vec<String>,
    identity_name: String,
    secrets: Secrets,
    collections: BTreeMap<String, CollectionDeclaration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionDeclaration {
    secrets: Secrets,
}

pub struct ScopeConfig {
    pub id: ScopeId,
    pub secrets: Secrets,
    pub members: BTreeSet<String>,
}

pub struct Host {
    pub config: ScopeConfig,
    pub identity: String,
    pub masters: Vec<String>,
}

#[derive(Default)]
pub struct Inventory {
    hosts: BTreeMap<String, Host>,
    collections: BTreeMap<String, ScopeConfig>,
}

impl Inventory {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let declarations: BTreeMap<String, Option<HostDeclaration>> =
            serde_json::from_slice(bytes)?;
        let mut inventory = Self::default();
        for host in declarations.into_values().flatten() {
            inventory.add_host(host)?;
        }
        ensure!(!inventory.hosts.is_empty(), "no enabled hosts in inventory");
        Ok(inventory)
    }

    pub fn scope_configs(&self) -> impl Iterator<Item = &ScopeConfig> {
        // Host identities must be available before a collection uses them.
        self.hosts
            .values()
            .map(|host| &host.config)
            .chain(self.collections.values())
    }

    pub fn scope_config(&self, scope: Scope<'_>) -> Option<&ScopeConfig> {
        match scope.kind {
            ScopeKind::Host => self.hosts.get(scope.owner).map(|host| &host.config),
            ScopeKind::Collection => self.collections.get(scope.owner),
        }
    }

    pub fn recipients(
        &self,
        config: &ScopeConfig,
        mut public_key: impl FnMut(&Host) -> Result<String>,
    ) -> Result<Vec<String>> {
        let mut recipients = BTreeSet::new();
        for member in &config.members {
            let host = &self.hosts[member];
            recipients.extend(host.masters.iter().cloned());
            recipients.insert(public_key(host)?);
        }
        Ok(recipients.into_iter().collect())
    }

    fn add_host(&mut self, host: HostDeclaration) -> Result<()> {
        let name = host.hostname;
        component(&name)?;
        ensure!(
            !host.master_recipients.is_empty(),
            "host {name} needs a master recipient"
        );
        for recipient in &host.master_recipients {
            envelope::recipient(recipient).context("invalid master recipient")?;
        }
        ensure!(
            host.secrets
                .get(&host.identity_name)
                .is_some_and(|g| matches!(g, Generator::Age(_))),
            "host identity must use the age generator"
        );
        validate_secrets(&host.secrets)?;
        for (owner, declaration) in host.collections {
            self.merge_collection(&name, owner, declaration)?;
        }
        let config = ScopeConfig {
            id: ScopeId {
                kind: ScopeKind::Host,
                owner: name.clone(),
            },
            secrets: host.secrets,
            members: BTreeSet::from([name.clone()]),
        };
        let host = Host {
            config,
            identity: host.identity_name,
            masters: host.master_recipients,
        };
        ensure!(
            self.hosts.insert(name.clone(), host).is_none(),
            "duplicate hostname {name}"
        );
        Ok(())
    }

    fn merge_collection(
        &mut self,
        member: &str,
        owner: String,
        declaration: CollectionDeclaration,
    ) -> Result<()> {
        component(&owner)?;
        validate_secrets(&declaration.secrets)?;
        let config = self
            .collections
            .entry(owner.clone())
            .or_insert_with(|| ScopeConfig {
                id: ScopeId {
                    kind: ScopeKind::Collection,
                    owner,
                },
                secrets: Secrets::new(),
                members: BTreeSet::new(),
            });
        config.members.insert(member.to_owned());
        for (key, generator) in declaration.secrets {
            if let Some(previous) = config.secrets.insert(key.clone(), generator.clone()) {
                ensure!(
                    previous == generator,
                    "conflicting generators for {}/{key}",
                    config.id.owner
                );
            }
        }
        Ok(())
    }
}

pub fn component(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 100
            && value.as_bytes()[0].is_ascii_alphanumeric()
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')),
        "invalid name {value:?}"
    );
    Ok(())
}

fn validate_secrets(secrets: &Secrets) -> Result<()> {
    for name in secrets.keys() {
        component(name)?;
        ensure!(name != SEED_NAME, "reserved secret name {name}");
    }
    Ok(())
}
