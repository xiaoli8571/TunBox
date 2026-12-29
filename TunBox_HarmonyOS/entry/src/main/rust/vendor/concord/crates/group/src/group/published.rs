use super::{Group, Members, Policy};

impl Group {
    pub(crate) fn refresh_provider(&self, provider: &crate::ProxyProvider) {
        if matches!(self.policy(), Policy::Select { .. })
            && self
                .parts
                .uses
                .iter()
                .any(|source| std::ptr::eq(source.as_ref(), provider))
        {
            self.members();
        }
    }

    pub(super) fn is_current(&self, members: &Members) -> bool {
        let versions = members.versions();
        self.parts.uses.len() == versions.len()
            && self
                .parts
                .uses
                .iter()
                .zip(versions)
                .all(|(provider, version)| provider.version() == *version)
    }

    pub(crate) fn current_members_id_if_fresh(&self) -> Option<u64> {
        let members = self.members.load();
        self.is_current(&members).then(|| members.id())
    }
}
