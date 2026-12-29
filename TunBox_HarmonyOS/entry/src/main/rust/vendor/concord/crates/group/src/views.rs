use std::sync::Arc;

use concord_common::{Address, Network};

use crate::group::{Group, Policy};
use crate::health::HealthSnapshot;
use crate::node::{Item, Leaf, Node};
use crate::outbounds::{Entry, Outbounds, dummy_flow};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeView {
    pub name: Arc<str>,
    pub kind: &'static str,
    pub provider: Option<Arc<str>>,
}

/// `now` is `None` for load balancing and `all` is `None` when a load balancer
/// has no members; `expected_status` and `fixed` exist only on the kinds the
/// host reads them from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupView {
    pub name: Arc<str>,
    pub kind: &'static str,
    pub now: Option<String>,
    pub all: Option<Vec<Arc<str>>>,
    pub test_url: String,
    pub expected_status: Option<String>,
    pub fixed: Option<String>,
    pub hidden: bool,
    pub icon: String,
    pub empty_fallback: Arc<str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyView {
    Node(NodeView),
    Group(GroupView),
}

#[derive(Clone, Debug, Default)]
pub struct ProxyViews {
    pub all: Vec<Arc<str>>,
    pub proxies: Vec<(Arc<str>, ProxyView)>,
}

fn node_view(leaf: &Leaf) -> NodeView {
    NodeView {
        name: leaf.name().clone(),
        kind: leaf.info().kind.wire_name(),
        provider: leaf.provider().cloned(),
    }
}

impl Outbounds {
    fn group_view(&self, group: &Arc<Group>) -> GroupView {
        let flow = dummy_flow(Address::new("", 0), Network::Tcp);
        let members = group.members();
        let listing = group.listing(&members);
        let load_balance = matches!(group.policy(), Policy::LoadBalance(_));
        let is_select = matches!(group.policy(), Policy::Select { .. });
        let hidden = group.hidden() || (self.builtin_global() && group.name().as_ref() == "GLOBAL");
        GroupView {
            name: group.name().clone(),
            kind: group.type_name(),
            now: (!load_balance).then(|| group.now(&flow)),
            all: if load_balance && listing.is_empty() {
                None
            } else {
                Some(listing)
            },
            test_url: if is_select && *group.url() == self.shared.default_url {
                String::new()
            } else {
                group.url().to_string()
            },
            expected_status: (!is_select).then(|| group.expected_text().to_string()),
            fixed: matches!(
                group.policy(),
                Policy::UrlTest { .. } | Policy::Smart { .. } | Policy::Fallback
            )
            .then(|| group.fixed()),
            hidden,
            icon: group.icon().to_string(),
            empty_fallback: group.empty_fallback().name().clone(),
        }
    }

    fn own_leaves(&self) -> impl Iterator<Item = &Arc<Leaf>> {
        let names = self.node_order().iter();
        names.filter_map(|name| match self.table().get(name) {
            Some(Entry::Leaf(leaf)) => Some(leaf),
            _ => None,
        })
    }

    /// The profile's own nodes and groups, including those whose name a provider's node
    /// takes in `views`.
    pub fn profile_members(&self) -> Vec<(ProxyView, NodeStateView)> {
        let leaves = self.own_leaves().map(|leaf| {
            let state = self.state_of(&Node::Leaf(leaf.clone()));
            (ProxyView::Node(node_view(leaf)), state)
        });
        let groups = self.groups().iter().map(|group| {
            let state = self.state_of(&Node::Group(group.clone()));
            (ProxyView::Group(self.group_view(group)), state)
        });
        leaves.chain(groups).collect()
    }

    /// The profile's own node or group of the name, whatever a rule reaches by it.
    pub fn profile_node(&self, name: &str) -> Option<Node> {
        if let Some(group) = self.groups().iter().find(|g| g.name().as_ref() == name) {
            return Some(Node::Group(group.clone()));
        }
        let leaf = self
            .own_leaves()
            .find(|leaf| leaf.name().as_ref() == name)?;
        Some(Node::Leaf(leaf.clone()))
    }

    fn visit_routable(&self, mut visit: impl FnMut(Node)) {
        let mut shadowed = std::collections::HashMap::new();
        let mut from_providers = Vec::new();
        for provider in self.providers() {
            for item in provider.nodes().winners() {
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    shadowed.entry(item.name().clone())
                {
                    slot.insert(matches!(item, Item::Ghost(_)));
                    if let Item::Live(node) = item {
                        from_providers.push(node.clone());
                    }
                }
            }
        }
        for name in self.node_order() {
            if !shadowed.contains_key(name)
                && let Some(Entry::Leaf(leaf)) = self.table().get(name)
            {
                visit(Node::Leaf(leaf.clone()));
            }
        }
        for node in from_providers {
            visit(node);
        }
        for group in self.groups() {
            match shadowed.get(group.name()) {
                None => visit(Node::Group(group.clone())),
                // A quarantined name hides the row but still settles the group's stale pick.
                Some(true) => {
                    group.now(&dummy_flow(Address::new("", 0), Network::Tcp));
                }
                Some(false) => {}
            }
        }
    }

    /// What `proxy.list` shows: group names in config order with the built-in
    /// `GLOBAL` first, and every routable name, where a provider's node wins a
    /// name it shares with a node of the profile.
    pub fn views(&self) -> ProxyViews {
        let mut all: Vec<Arc<str>> = self
            .groups()
            .iter()
            .filter(|group| !(self.builtin_global() && group.name().as_ref() == "GLOBAL"))
            .map(|group| group.name().clone())
            .collect();
        if self.builtin_global() {
            all.insert(0, Arc::from("GLOBAL"));
        }

        let mut proxies: Vec<(Arc<str>, ProxyView)> = Vec::new();
        self.visit_routable(|item| match &item {
            Node::Leaf(leaf) => {
                proxies.push((leaf.name().clone(), ProxyView::Node(node_view(leaf))))
            }
            Node::Group(group) => proxies.push((
                group.name().clone(),
                ProxyView::Group(self.group_view(group)),
            )),
        });
        ProxyViews { all, proxies }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStateView {
    pub name: Arc<str>,
    pub udp: bool,
    pub health: HealthSnapshot,
}

impl Outbounds {
    /// Every routable name when `names` is `None`; unknown names are left out.
    pub fn node_states(&self, names: Option<&[String]>) -> Vec<NodeStateView> {
        if let Some(names) = names {
            return names
                .iter()
                .filter_map(|name| self.node(name))
                .map(|node| self.state_of(&node))
                .collect();
        }
        let mut states = Vec::new();
        self.visit_routable(|node| states.push(self.state_of(&node)));
        states
    }

    fn state_of(&self, node: &Node) -> NodeStateView {
        NodeStateView {
            udp: self.udp_of(node),
            health: node.health().snapshot(),
            name: node.name().clone(),
        }
    }

    pub(crate) fn provider_leaf(&self, provider: &str, name: &str) -> Option<Arc<Leaf>> {
        self.provider(provider)?.nodes().get(name).cloned()
    }

    pub fn provider_member(&self, provider: &str, name: &str) -> Option<(NodeView, NodeStateView)> {
        let leaf = self.provider_leaf(provider, name)?;
        let state = self.state_of(&Node::Leaf(leaf.clone()));
        Some((node_view(&leaf), state))
    }

    /// One provider's own nodes, including those whose name another node hides in `views`.
    pub fn provider_members(&self, provider: &str) -> Vec<(NodeView, NodeStateView)> {
        let Some(provider) = self.provider(provider) else {
            return Vec::new();
        };
        let nodes = provider.nodes();
        nodes
            .items()
            .iter()
            .filter_map(|item| match item {
                Item::Live(node @ Node::Leaf(leaf)) => Some((node_view(leaf), self.state_of(node))),
                _ => None,
            })
            .collect()
    }
}
