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

type HostDeclarations = BTreeMap<String, Option<HostDeclaration>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FlakeCollectionDeclaration {
    master_recipients: Vec<String>,
    secrets: Secrets,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlakeInventory {
    version: u64,
    hosts: HostDeclarations,
    collections: BTreeMap<String, FlakeCollectionDeclaration>,
}

#[derive(Deserialize)]
struct InventoryVersion {
    #[serde(default)]
    version: serde_json::Value,
}

enum Member {
    Host(String),
    Flake(Vec<String>),
}

pub struct ScopeConfig {
    pub id: ScopeId,
    pub secrets: Secrets,
    members: Vec<Member>,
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
        let version: InventoryVersion = serde_json::from_slice(bytes)?;
        let (hosts, collections) = if version.version.is_number() {
            let flake: FlakeInventory = serde_json::from_slice(bytes)?;
            ensure!(
                flake.version == 1,
                "unsupported inventory version {}",
                flake.version
            );
            (flake.hosts, flake.collections)
        } else {
            (
                serde_json::from_slice::<HostDeclarations>(bytes)?,
                BTreeMap::new(),
            )
        };
        let mut inventory = Self::default();
        for (owner, declaration) in collections {
            validate_recipients(&declaration.master_recipients)
                .with_context(|| format!("flake collection {owner}"))?;
            inventory.merge_collection(
                owner,
                Member::Flake(declaration.master_recipients),
                declaration.secrets,
            )?;
        }
        for host in hosts.into_values().flatten() {
            inventory.add_host(host)?;
        }
        ensure!(
            !inventory.hosts.is_empty() || !inventory.collections.is_empty(),
            "no enabled hosts or declared collections in inventory"
        );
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
            match member {
                Member::Host(name) => {
                    let host = &self.hosts[name];
                    recipients.extend(host.masters.iter().cloned());
                    recipients.insert(public_key(host)?);
                }
                Member::Flake(masters) => recipients.extend(masters.iter().cloned()),
            }
        }
        Ok(recipients.into_iter().collect())
    }

    fn add_host(&mut self, host: HostDeclaration) -> Result<()> {
        let name = host.hostname;
        component(&name)?;
        validate_recipients(&host.master_recipients).with_context(|| format!("host {name}"))?;
        ensure!(
            host.secrets
                .get(&host.identity_name)
                .is_some_and(|g| matches!(g, Generator::Age(_))),
            "host identity must use the age generator"
        );
        validate_secrets(&host.secrets)?;
        for (owner, declaration) in host.collections {
            self.merge_collection(owner, Member::Host(name.clone()), declaration.secrets)?;
        }
        let config = ScopeConfig {
            id: ScopeId {
                kind: ScopeKind::Host,
                owner: name.clone(),
            },
            secrets: host.secrets,
            members: vec![Member::Host(name.clone())],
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

    fn merge_collection(&mut self, owner: String, member: Member, secrets: Secrets) -> Result<()> {
        component(&owner)?;
        validate_secrets(&secrets)?;
        let config = self
            .collections
            .entry(owner.clone())
            .or_insert_with(|| ScopeConfig {
                id: ScopeId {
                    kind: ScopeKind::Collection,
                    owner,
                },
                secrets: Secrets::new(),
                members: Vec::new(),
            });
        config.members.push(member);
        for (key, generator) in secrets {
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

fn validate_recipients(recipients: &[String]) -> Result<()> {
    ensure!(!recipients.is_empty(), "needs a master recipient");
    for recipient in recipients {
        envelope::recipient(recipient).context("invalid master recipient")?;
    }
    Ok(())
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
