//! What `mitm.moduleStatus` answers: each module the profile names and how it stands.

use concord_config::mitm::module::{ModuleOff, NetworkDef, ResourceKind};
use concord_config::mitm::modules::{AppliedModule, ModuleProblem, RefusedRule, host_network};

use super::store::ResourceStore;
pub use super::store::{FailureReason, FetchFailure, ResourceState};

#[derive(Clone, Debug)]
pub struct ModuleStatus {
    pub name: String,
    pub enabled: bool,
    pub in_force: bool,
    pub problem: Option<ModuleProblem>,
    pub off: Option<ModuleOff>,
    pub resources: Vec<ResourceStatus>,
    /// Rules left out of the profile, by the module line that wrote them.
    pub refused_rules: Vec<RefusedRule>,
    /// What of the module's network requests the host carries out.
    pub host_network: NetworkDef,
}

#[derive(Clone, Debug)]
pub struct ResourceStatus {
    pub url: String,
    pub kind: ResourceKind,
    pub lines: Vec<u32>,
    pub file: Option<String>,
    pub state: ResourceState,
    pub error: Option<FetchFailure>,
}

pub(super) fn module_status(module: &AppliedModule, resources: &ResourceStore) -> ModuleStatus {
    ModuleStatus {
        name: module.spec.name.clone(),
        enabled: module.spec.enabled,
        in_force: module.in_force(),
        problem: module.problem.clone(),
        off: module.def.off.clone(),
        resources: module
            .def
            .resources
            .iter()
            .map(|resource| {
                let (file, state, error) =
                    resources.state_of_for_module(&module.spec.name, &resource.url);
                ResourceStatus {
                    url: resource.url.clone(),
                    kind: resource.kind,
                    lines: resource.lines.clone(),
                    file,
                    state,
                    error,
                }
            })
            .collect(),
        refused_rules: module.refused_rules.clone(),
        host_network: host_network(std::slice::from_ref(module)),
    }
}
