use crate::PlatformError;
use crate::directory::{check_shown_name, repo_ids_by_name, validate_slug};
use crate::operation::{Cx, Page, PublicCx, PublicRun, Run, list_page};
use crate::orgs::require_org;
use oaktree_auth::{
    AuthError, IssuedToken, KeyProof, Permissions, delete_app, delete_installation,
    list_installations, load_app, load_installation, random_id, save_app, save_installation,
};
use oaktree_storage::Transaction;
use serde_json::json;
use std::collections::BTreeSet;
pub use oaktree_api::apps::*;

const MOST_KEYS: usize = 10;

fn forbidden_to_apps() -> Permissions {
    Permissions::PLATFORM
        .union(Permissions::ACCOUNT)
        .union(Permissions::ADMIN_ORG)
        .union(Permissions::APPS)
        .union(Permissions::RUNNER)
}

fn own_app(tx: &mut Transaction, org_id: &str, id: &str) -> Result<App, PlatformError> {
    let app = load_app(tx, id)?;
    if app.owner_org_id == org_id {
        Ok(app)
    } else {
        Err(PlatformError::NotFound(format!("app {id}")))
    }
}

fn own_installation(
    tx: &mut Transaction,
    org_id: &str,
    id: &str,
) -> Result<Installation, PlatformError> {
    let held = load_installation(tx, id)?;
    if held.org_id == org_id {
        Ok(held)
    } else {
        Err(PlatformError::NotFound(format!("installation {id}")))
    }
}

impl Run for SetApp {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<App, PlatformError> {
        check_shown_name(&self.display_name)?;
        if self.public_keys.is_empty() || self.public_keys.len() > MOST_KEYS {
            return Err(PlatformError::Validation(format!("an app has 1 to {MOST_KEYS} keys")));
        }
        let refused = self.permissions.intersect(forbidden_to_apps());
        if !refused.is_empty() {
            return Err(PlatformError::Validation(format!("an app can't have: {refused}")));
        }
        let org_id = cx.target().id.clone();
        let app = match &self.id {
            Some(id) => {
                let held = own_app(cx.tx, &org_id, id)?;
                let gone = held
                    .public_keys
                    .iter()
                    .any(|old| !self.public_keys.iter().any(|new| new.key_id == old.key_id));
                if gone {
                    cx.service.auth().revoke_all(cx.tx, &format!("app:{id}"))?;
                }
                App {
                    display_name: self.display_name.clone(),
                    public_keys: self.public_keys.clone(),
                    requested_permissions: self.permissions,
                    ..held
                }
            }
            None => App {
                id: format!("a_{}", random_id()?),
                owner_org_id: org_id,
                display_name: self.display_name.clone(),
                public_keys: self.public_keys.clone(),
                requested_permissions: self.permissions,
                created_at_ns: cx.now_ns,
            },
        };
        save_app(cx.tx, &app)?;
        cx.emit("app.set", json!({ "app": app.id }))?;
        Ok(app)
    }
}

impl Run for ListApps {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Page<App>, PlatformError> {
        let org_id = cx.target().id.clone();
        let own = |app: &App| app.owner_org_id == org_id;
        list_page(cx.tx, oaktree_auth::APPS, "", self.after.as_deref(), self.limit, own)
    }
}

impl Run for DeleteApp {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let org_id = cx.target().id.clone();
        own_app(cx.tx, &org_id, &self.id)?;
        cx.service.auth().revoke_all(cx.tx, &format!("app:{}", self.id))?;
        delete_app(cx.tx, &self.id)?;
        cx.emit("app.deleted", json!({ "app": self.id }))
    }
}

impl Run for SetInstallation {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Installation, PlatformError> {
        let org_id = cx.target().id.clone();
        let app = load_app(cx.tx, &self.app)?;
        let beyond = self.permissions.without(app.requested_permissions);
        if !beyond.is_empty() {
            return Err(PlatformError::Validation(format!("the app doesn't ask for: {beyond}")));
        }
        let repo_ids = match &self.repos {
            Some(names) => {
                Some(repo_ids_by_name(cx.tx, &org_id, names)?.into_iter().collect::<Vec<_>>())
            }
            None => None,
        };
        let held = list_installations(cx.tx, &org_id)?
            .into_iter()
            .find(|held| held.app_id == app.id);
        let (id, created_at_ns) = match held {
            Some(held) => (held.id, held.created_at_ns),
            None => (format!("i_{}", random_id()?), cx.now_ns),
        };
        let installation = Installation {
            id,
            app_id: app.id,
            org_id,
            repo_ids,
            write_paths: self.write_paths.clone(),
            permissions: self.permissions,
            suspended: self.suspended,
            created_at_ns,
        };
        save_installation(cx.tx, &installation)?;
        cx.emit("installation.set", json!({ "installation": installation }))?;
        Ok(installation)
    }
}

impl Run for ListInstallations {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<Installation>, PlatformError> {
        let org_id = cx.target().id.clone();
        Ok(list_installations(cx.tx, &org_id)?)
    }
}

impl Run for RemoveInstallation {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<(), PlatformError> {
        let org_id = cx.target().id.clone();
        let held = own_installation(cx.tx, &org_id, &self.id)?;
        cx.service.auth().revoke_all(cx.tx, &format!("installation:{}", self.id))?;
        delete_installation(cx.tx, &held)?;
        cx.emit("installation.removed", json!({ "installation": self.id }))
    }
}

fn named_repo(
    tx: &mut Transaction,
    proof: &KeyProof,
    repo: Option<&String>,
) -> Result<Option<String>, PlatformError> {
    let Some(name) = repo else {
        return Ok(None);
    };
    validate_slug(name)?;
    let refused = || AuthError::ImpersonationBlocked(proof.subject.clone());
    let installation = load_installation(tx, &proof.subject).map_err(|_| refused())?;
    require_org(tx, &installation.org_id)?;
    let names = BTreeSet::from([name.clone()]);
    Ok(repo_ids_by_name(tx, &installation.org_id, &names)
        .map_err(|_| refused())?
        .into_iter()
        .next())
}

impl PublicRun for SignInApp {
    fn run(&self, cx: &mut PublicCx<'_>) -> Result<IssuedToken, PlatformError> {
        let input = self;
        let repo_id = named_repo(cx.tx, &input.proof, input.repo.as_ref())?;
        let auth = cx.service.auth();
        Ok(auth.issue_for_installation(cx.tx, &input.proof, repo_id, input.ttl_seconds, cx.now_ns)?)
    }
}

impl Run for ActForMe {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<IssuedToken, PlatformError> {
        let repo_id = named_repo(cx.tx, &self.proof, self.repo.as_ref())?;
        let user = cx.permit.token();
        let auth = cx.service.auth();
        Ok(auth.issue_app_on_behalf(
            cx.tx,
            user,
            &self.proof,
            repo_id,
            self.ttl_seconds,
            cx.now_ns,
        )?)
    }
}
