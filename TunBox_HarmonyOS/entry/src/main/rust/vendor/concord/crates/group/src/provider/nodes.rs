use std::collections::HashMap;
use std::sync::Arc;

use concord_config::LoadReport;

use crate::node::{Ghost, Item, Leaf, Node};

#[derive(Default)]
pub(crate) struct Content {
    pub items: Vec<Item>,
    pub report: LoadReport,
}

/// What a provider holds right now. A new content gives a new value with the
/// next version, so a reader never sees half of an update.
pub struct ProviderNodes {
    version: u32,
    items: Vec<Item>,
    live: HashMap<Arc<str>, usize>,
    ghosts: HashMap<Arc<str>, usize>,
    report: LoadReport,
}

impl ProviderNodes {
    pub(crate) fn new(version: u32, content: Content) -> Self {
        let Content { items, report } = content;
        let mut live = HashMap::new();
        let mut ghosts = HashMap::new();
        for (index, item) in items.iter().enumerate() {
            let entries = match item {
                Item::Live(Node::Leaf(_)) => &mut live,
                Item::Live(Node::Group(_)) => continue,
                Item::Ghost(_) => &mut ghosts,
            };
            entries.entry(item.name().clone()).or_insert(index);
        }
        ProviderNodes {
            version,
            items,
            live,
            ghosts,
            report,
        }
    }

    pub(crate) fn report(&self) -> &LoadReport {
        &self.report
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn items(&self) -> &[Item] {
        &self.items
    }

    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&Arc<Leaf>> {
        match self.items.get(*self.live.get(name)?)? {
            Item::Live(Node::Leaf(leaf)) => Some(leaf),
            _ => None,
        }
    }

    pub fn ghost(&self, name: &str) -> Option<&Arc<Ghost>> {
        match self.items.get(*self.ghosts.get(name)?)? {
            Item::Ghost(ghost) => Some(ghost),
            _ => None,
        }
    }

    pub(crate) fn winner(&self, name: &str) -> Option<usize> {
        self.live
            .get(name)
            .or_else(|| self.ghosts.get(name))
            .copied()
    }

    pub(crate) fn winners(&self) -> impl Iterator<Item = &Item> {
        self.items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| (self.winner(item.name()) == Some(i)).then_some(item))
    }

    pub fn ghosts(&self) -> impl Iterator<Item = &Arc<Ghost>> {
        self.items.iter().filter_map(|item| match item {
            Item::Ghost(ghost) => Some(ghost),
            Item::Live(_) => None,
        })
    }
}
