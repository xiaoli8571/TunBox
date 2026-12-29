//! The leave to start decrypting: what the section in force allows and what holding it means.

use std::sync::Arc;

use tokio_util::sync::CancellationToken;

use crate::ca::Ca;
use crate::config::normalize_fingerprint;

/// The CA the host says it trusts, normalized before a commit begins.
pub(crate) struct HostPin(Option<Arc<str>>);

impl HostPin {
    pub(crate) fn new(fingerprint: Option<String>) -> HostPin {
        HostPin(fingerprint.map(|text| Arc::from(normalize_fingerprint(&text))))
    }

    pub(crate) fn into_inner(self) -> Option<Arc<str>> {
        self.0
    }
}

/// Which handshakes the section in force lets decrypt.
#[derive(Clone, Default)]
pub(crate) enum Section {
    #[default]
    Off,
    /// Under whatever CA is loaded, which the host's word on what it trusts does not bind.
    Open,
    /// Under the CA of this fingerprint, if the host does not say it trusts another.
    Pinned(Arc<str>),
}

impl Section {
    pub(crate) fn of(decrypt: bool, pin: &str) -> Section {
        match (decrypt, pin) {
            (false, _) => Section::Off,
            (true, "") => Section::Open,
            (true, pin) => Section::Pinned(Arc::from(pin)),
        }
    }
}

/// What looking for the home directory's CA has found.
#[derive(Clone)]
pub(crate) enum CaState {
    Unread,
    Ready(Arc<Ca>),
    Missing,
    Failed(Arc<str>),
}

impl CaState {
    pub(crate) fn ready(&self) -> Option<&Arc<Ca>> {
        match self {
            CaState::Ready(ca) => Some(ca),
            _ => None,
        }
    }
}

/// Whether what the host says it trusts, if it says anything, is this CA.
fn host_accepts(host: Option<&str>, ca: &Ca) -> bool {
    host.is_none_or(|host| host == ca.fingerprint())
}

/// A CA to sign with and the leave to start decrypting under it.
pub(crate) struct Authorization {
    pub ca: Arc<Ca>,
    pub revoked: CancellationToken,
}

impl Authorization {
    /// What a handshake that ran under this leave comes to. Read after it ended, this is
    /// where a connection is admitted to decryption.
    pub(crate) fn admits<T>(&self, handshake: Option<T>) -> Option<T> {
        handshake.filter(|_| !self.revoked.is_cancelled())
    }
}

/// One publication of the authority: the CA in force and what may be decrypted under it.
pub(crate) struct AuthorityState {
    pub ca: CaState,
    /// What the host says it trusts, kept while no CA is loaded.
    pub host: Option<Arc<str>>,
    pub section: Section,
    /// The leave to start decrypting: a child of the CA's `retired`, cancelled as well
    /// once `section` and `host` no longer allow that CA.
    pub leave: CancellationToken,
    /// The leave for what a pinned section chose: a child of `leave`, cancelled for good once
    /// the host says it trusts another CA, whichever section is then in force.
    pub pinned: CancellationToken,
}

impl AuthorityState {
    /// The leaves of the publication that follows this one. What no longer holds is
    /// cancelled here, a CA that left among it.
    pub(crate) fn leaves(
        &self,
        ca: Option<&Arc<Ca>>,
        section: &Section,
        host: Option<&str>,
    ) -> (CancellationToken, CancellationToken) {
        let kept = matches!((self.ca.ready(), ca), (Some(a), Some(b)) if Arc::ptr_eq(a, b));
        let allowed = ca
            .as_ref()
            .is_some_and(|ca| self.leave_for(section, ca, host).is_some());
        let leave = if kept && allowed && !self.leave.is_cancelled() {
            self.leave.clone()
        } else {
            self.leave.cancel();
            let next = ca
                .as_ref()
                .map_or_else(CancellationToken::new, |ca| ca.retired().child_token());
            if !allowed {
                next.cancel();
            }
            next
        };
        let pinned = if ca.is_some_and(|ca| !host_accepts(host, ca)) {
            self.pinned.cancel();
            let next = leave.child_token();
            next.cancel();
            next
        } else if self.pinned.is_cancelled() {
            leave.child_token()
        } else {
            self.pinned.clone()
        };
        if let (Some(old), false) = (self.ca.ready(), kept) {
            old.retire();
        }
        (leave, pinned)
    }

    /// A section a reload replaced still binds the connections it chose.
    pub(crate) fn signer_for(&self, selected: &Section) -> Option<(&Arc<Ca>, &CancellationToken)> {
        let ca = self.ca.ready().filter(|_| !self.leave.is_cancelled())?;
        Some((ca, self.leave_for(selected, ca, self.host.as_deref())?))
    }

    fn leave_for(
        &self,
        section: &Section,
        ca: &Ca,
        host: Option<&str>,
    ) -> Option<&CancellationToken> {
        match section {
            Section::Off => None,
            Section::Open => Some(&self.leave),
            Section::Pinned(pin) => {
                (**pin == *ca.fingerprint() && host_accepts(host, ca)).then_some(&self.pinned)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use concord_platform::HomeDir;

    use super::*;
    use crate::ca::Authority;

    fn home() -> (tempfile::TempDir, Arc<HomeDir>) {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        (dir, home)
    }

    #[test]
    fn a_leave_withdrawn_before_the_handshake_is_admitted_admits_nothing() {
        let (_dir, home) = home();
        let authority = Authority::new(home);
        authority.renew().unwrap();
        authority.commit_section(None, Section::Open, None);
        let authorized = authority.authorize(&Section::Open).unwrap();
        assert_eq!(authorized.admits(Some(())), Some(()));
        authority.commit_section(None, Section::Off, None);
        assert_eq!(authorized.admits(Some(())), None);
    }
}
