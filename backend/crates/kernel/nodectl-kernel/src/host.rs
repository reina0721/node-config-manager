use crate::{
    error::{DomainError, ErrorCode},
    graph::{Edge, topo_sort},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    marker::PhantomData,
    time::Duration,
};

/// Compile-time host lifecycle states: `Bound -> Ready -> Stopped`.
pub struct Bound;
pub struct Ready;
pub struct Stopped;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostMode {
    Daemon,
    OneShot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitLifecycleState {
    Bound,
    Initialized,
    Ready,
    Failed,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitDiagnostic {
    pub id: String,
    pub state: UnitLifecycleState,
    pub depends_on: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDiagnostics {
    pub mode: HostMode,
    pub state: String,
    pub topo_order: Vec<String>,
    pub units: Vec<UnitDiagnostic>,
}

type Closer = Box<dyn FnOnce() -> Result<(), DomainError> + Send>;
type UnitStep = Box<dyn FnOnce(&mut ResourceLedger) -> Result<(), DomainError> + Send>;
type QuiesceStep = Box<dyn FnOnce(Duration) -> Result<(), DomainError> + Send>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResourcePhase {
    Init,
    Start,
}

struct RegisteredResource {
    unit_id: String,
    phase: ResourcePhase,
    label: String,
    close: Closer,
}

/// Resource teardown ledger owned by `KernelHost`.
///
/// Units register each acquired resource via `defer` immediately after acquiring it.
/// Teardown runs in strict reverse-topological order, `Start` resources before `Init`
/// resources, and LIFO within the same unit and phase.
#[derive(Default)]
pub struct ResourceLedger {
    current_unit: String,
    current_phase: Option<ResourcePhase>,
    entries: Vec<RegisteredResource>,
}

impl ResourceLedger {
    fn begin(&mut self, unit_id: &str, phase: ResourcePhase) {
        self.current_unit = unit_id.to_owned();
        self.current_phase = Some(phase);
    }

    pub fn defer(
        &mut self,
        label: impl Into<String>,
        close: impl FnOnce() -> Result<(), DomainError> + Send + 'static,
    ) {
        self.entries.push(RegisteredResource {
            unit_id: self.current_unit.clone(),
            phase: self.current_phase.unwrap_or(ResourcePhase::Init),
            label: label.into(),
            close: Box::new(close),
        });
    }
}

/// Declarative execution unit registered with `KernelHost`.
pub struct HostUnit {
    pub id: String,
    pub depends_on: Vec<String>,
    pub init: Option<UnitStep>,
    pub start: Option<UnitStep>,
    pub background: Option<UnitStep>,
    pub quiesce: Option<QuiesceStep>,
}

impl HostUnit {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            depends_on: Vec::new(),
            init: None,
            start: None,
            background: None,
            quiesce: None,
        }
    }

    pub fn depends_on(mut self, deps: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.depends_on = deps.into_iter().map(Into::into).collect();
        self
    }

    pub fn on_init(
        mut self,
        f: impl FnOnce(&mut ResourceLedger) -> Result<(), DomainError> + Send + 'static,
    ) -> Self {
        self.init = Some(Box::new(f));
        self
    }

    pub fn on_start(
        mut self,
        f: impl FnOnce(&mut ResourceLedger) -> Result<(), DomainError> + Send + 'static,
    ) -> Self {
        self.start = Some(Box::new(f));
        self
    }

    pub fn on_background(
        mut self,
        f: impl FnOnce(&mut ResourceLedger) -> Result<(), DomainError> + Send + 'static,
    ) -> Self {
        self.background = Some(Box::new(f));
        self
    }

    pub fn on_quiesce(
        mut self,
        f: impl FnOnce(Duration) -> Result<(), DomainError> + Send + 'static,
    ) -> Self {
        self.quiesce = Some(Box::new(f));
        self
    }
}

/// Typestate microkernel host enforcing deterministic topological startup,
/// quiescent admission drain, prerequisite retention on blocked drain, and
/// reverse-topology LIFO resource release.
pub struct KernelHost<State> {
    mode: HostMode,
    order: Vec<String>,
    deps: BTreeMap<String, Vec<String>>,
    states: BTreeMap<String, UnitLifecycleState>,
    units: BTreeMap<String, HostUnit>,
    ledger: ResourceLedger,
    _state: PhantomData<State>,
}

impl KernelHost<Bound> {
    pub fn build(units: Vec<HostUnit>) -> Result<Self, DomainError> {
        let mut ids = Vec::with_capacity(units.len());
        let mut edges = Vec::new();
        let mut deps = BTreeMap::new();
        let mut unit_map = BTreeMap::new();
        let mut states = BTreeMap::new();

        for unit in units {
            if unit_map.contains_key(&unit.id) {
                return Err(DomainError::validation(format!(
                    "duplicate host unit `{}`",
                    unit.id
                )));
            }
            ids.push(unit.id.clone());
            for dep in &unit.depends_on {
                edges.push(Edge::new(
                    dep.clone(),
                    unit.id.clone(),
                    format!("depends_on({dep})"),
                ));
            }
            deps.insert(unit.id.clone(), unit.depends_on.clone());
            states.insert(unit.id.clone(), UnitLifecycleState::Bound);
            unit_map.insert(unit.id.clone(), unit);
        }

        let order = topo_sort(&ids, &edges)?;
        Ok(Self {
            mode: HostMode::Daemon,
            order,
            deps,
            states,
            units: unit_map,
            ledger: ResourceLedger::default(),
            _state: PhantomData,
        })
    }

    pub fn topo_order(&self) -> &[String] {
        &self.order
    }

    /// Execute the Init barrier across all units, then the Start (+ optional Background) barrier.
    /// Any failure immediately rolls back already-acquired resources in reverse-topology LIFO order.
    pub fn start(mut self, mode: HostMode) -> Result<KernelHost<Ready>, DomainError> {
        self.mode = mode;

        for id in &self.order {
            let init_fn = self.units.get_mut(id).and_then(|u| u.init.take());
            if let Some(step) = init_fn {
                self.ledger.begin(id, ResourcePhase::Init);
                if let Err(err) = step(&mut self.ledger) {
                    self.states.insert(id.clone(), UnitLifecycleState::Failed);
                    let _ = release_resources(&self.order, &mut self.ledger, &BTreeSet::new());
                    return Err(err);
                }
            }
            self.states
                .insert(id.clone(), UnitLifecycleState::Initialized);
        }

        for id in &self.order {
            let start_fn = self.units.get_mut(id).and_then(|u| u.start.take());
            if let Some(step) = start_fn {
                self.ledger.begin(id, ResourcePhase::Start);
                if let Err(err) = step(&mut self.ledger) {
                    self.states.insert(id.clone(), UnitLifecycleState::Failed);
                    let _ = release_resources(&self.order, &mut self.ledger, &BTreeSet::new());
                    return Err(err);
                }
            }
            if mode == HostMode::Daemon {
                let bg_fn = self.units.get_mut(id).and_then(|u| u.background.take());
                if let Some(step) = bg_fn {
                    self.ledger.begin(id, ResourcePhase::Start);
                    if let Err(err) = step(&mut self.ledger) {
                        self.states.insert(id.clone(), UnitLifecycleState::Failed);
                        let _ = release_resources(&self.order, &mut self.ledger, &BTreeSet::new());
                        return Err(err);
                    }
                }
            }
            self.states.insert(id.clone(), UnitLifecycleState::Ready);
        }

        Ok(KernelHost {
            mode: self.mode,
            order: self.order,
            deps: self.deps,
            states: self.states,
            units: self.units,
            ledger: self.ledger,
            _state: PhantomData,
        })
    }
}

impl KernelHost<Ready> {
    pub fn topo_order(&self) -> &[String] {
        &self.order
    }

    pub fn diagnostics(&self) -> HostDiagnostics {
        let units = self
            .order
            .iter()
            .map(|id| UnitDiagnostic {
                id: id.clone(),
                state: self
                    .states
                    .get(id)
                    .copied()
                    .unwrap_or(UnitLifecycleState::Bound),
                depends_on: self.deps.get(id).cloned().unwrap_or_default(),
            })
            .collect();
        HostDiagnostics {
            mode: self.mode,
            state: "ready".into(),
            topo_order: self.order.clone(),
            units,
        }
    }

    /// Quiesce all units in reverse topological order, then release Start and Init resources
    /// in reverse-topology + LIFO order.
    ///
    /// If any consumer fails to quiesce within `timeout`, all of its transitive prerequisites
    /// retain their resources so active in-flight work is never torn down underneath it.
    pub fn stop(mut self, timeout: Duration) -> Result<KernelHost<Stopped>, DomainError> {
        let mut failures = Vec::new();
        let mut retained_prereqs = BTreeSet::new();

        for id in self.order.iter().rev() {
            let quiesce_fn = self.units.get_mut(id).and_then(|u| u.quiesce.take());
            if let Some(quiesce) = quiesce_fn
                && let Err(err) = quiesce(timeout)
            {
                failures.push(format!("quiesce {id}: {err}"));
                collect_transitive_deps(id, &self.deps, &mut retained_prereqs);
                retained_prereqs.insert(id.clone());
            }
        }

        if let Err(err) = release_resources(&self.order, &mut self.ledger, &retained_prereqs) {
            failures.push(err.detail);
        }

        for id in &self.order {
            if !retained_prereqs.contains(id) {
                self.states.insert(id.clone(), UnitLifecycleState::Stopped);
            }
        }

        if !failures.is_empty() {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                format!("host shutdown incomplete: {}", failures.join("; ")),
            ));
        }

        Ok(KernelHost {
            mode: self.mode,
            order: self.order,
            deps: self.deps,
            states: self.states,
            units: self.units,
            ledger: self.ledger,
            _state: PhantomData,
        })
    }
}

fn collect_transitive_deps(
    unit_id: &str,
    deps: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    if let Some(direct) = deps.get(unit_id) {
        for dep in direct {
            if out.insert(dep.clone()) {
                collect_transitive_deps(dep, deps, out);
            }
        }
    }
}

fn release_resources(
    order: &[String],
    ledger: &mut ResourceLedger,
    retained_units: &BTreeSet<String>,
) -> Result<(), DomainError> {
    let mut entries = std::mem::take(&mut ledger.entries);
    let mut retained = Vec::new();
    let mut failures = Vec::new();

    for phase in [ResourcePhase::Start, ResourcePhase::Init] {
        for unit_id in order.iter().rev() {
            if retained_units.contains(unit_id) {
                continue;
            }
            let mut unit_phase_entries = Vec::new();
            let mut rest = Vec::new();
            for entry in entries.drain(..) {
                if entry.unit_id == *unit_id && entry.phase == phase {
                    unit_phase_entries.push(entry);
                } else {
                    rest.push(entry);
                }
            }
            entries = rest;
            // Strict LIFO within the same unit and phase.
            while let Some(res) = unit_phase_entries.pop() {
                if let Err(err) = (res.close)() {
                    failures.push(format!("release {}/{}: {}", res.unit_id, res.label, err));
                }
            }
        }
    }

    retained.extend(entries);
    ledger.entries = retained;

    if failures.is_empty() {
        Ok(())
    } else {
        Err(DomainError::new(
            ErrorCode::RollbackIncomplete,
            failures.join("; "),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    #[test]
    fn provider_stays_open_during_consumer_quiesce_and_releases_in_reverse_lifo() {
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let provider_closed = Arc::new(AtomicBool::new(false));
        let drain_saw_provider_open = Arc::new(AtomicBool::new(false));

        let ev_p = Arc::clone(&events);
        let closed_p = Arc::clone(&provider_closed);
        let provider = HostUnit::new("sys.store").on_init(move |res| {
            ev_p.lock().unwrap().push("init:store".into());
            let e1 = Arc::clone(&ev_p);
            res.defer("lock", move || {
                e1.lock().unwrap().push("close:store/lock".into());
                Ok(())
            });
            let e2 = Arc::clone(&ev_p);
            let c2 = Arc::clone(&closed_p);
            res.defer("handle", move || {
                c2.store(true, Ordering::SeqCst);
                e2.lock().unwrap().push("close:store/handle".into());
                Ok(())
            });
            Ok(())
        });

        let ev_c = Arc::clone(&events);
        let closed_c = Arc::clone(&provider_closed);
        let saw_open = Arc::clone(&drain_saw_provider_open);
        let consumer = HostUnit::new("dom.admin")
            .depends_on(["sys.store"])
            .on_start(move |res| {
                ev_c.lock().unwrap().push("start:admin".into());
                let e = Arc::clone(&ev_c);
                res.defer("listener", move || {
                    e.lock().unwrap().push("close:admin/listener".into());
                    Ok(())
                });
                Ok(())
            })
            .on_quiesce(move |_| {
                saw_open.store(!closed_c.load(Ordering::SeqCst), Ordering::SeqCst);
                Ok(())
            });

        let bound = KernelHost::build(vec![consumer, provider]).unwrap();
        assert_eq!(bound.topo_order(), &["sys.store", "dom.admin"]);
        let ready = bound.start(HostMode::Daemon).unwrap();
        let _stopped = ready.stop(Duration::from_secs(2)).unwrap();

        assert!(drain_saw_provider_open.load(Ordering::SeqCst));
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "init:store",
                "start:admin",
                "close:admin/listener",
                "close:store/handle",
                "close:store/lock",
            ]
        );
    }

    #[test]
    fn negative_control_hung_consumer_retains_prerequisite_provider_resource() {
        let provider_closed = Arc::new(AtomicBool::new(false));
        let cp = Arc::clone(&provider_closed);
        let provider = HostUnit::new("sys.db").on_init(move |res| {
            res.defer("conn", move || {
                cp.store(true, Ordering::SeqCst);
                Ok(())
            });
            Ok(())
        });
        let consumer = HostUnit::new("dom.worker")
            .depends_on(["sys.db"])
            .on_quiesce(|_| Err(DomainError::new(ErrorCode::Busy, "drain timed out")));

        let ready = KernelHost::build(vec![provider, consumer])
            .unwrap()
            .start(HostMode::Daemon)
            .unwrap();
        let err = ready
            .stop(Duration::from_millis(20))
            .err()
            .expect("must fail");
        assert_eq!(err.code, ErrorCode::RuntimeFailed);
        assert!(
            !provider_closed.load(Ordering::SeqCst),
            "prerequisite provider resource must NOT close while consumer drain is blocked"
        );
    }

    #[test]
    fn oneshot_mode_skips_background_tasks() {
        let bg_ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&bg_ran);
        let unit = HostUnit::new("dom.share").on_background(move |_| {
            flag.store(true, Ordering::SeqCst);
            Ok(())
        });
        let ready = KernelHost::build(vec![unit])
            .unwrap()
            .start(HostMode::OneShot)
            .unwrap();
        let _ = ready.stop(Duration::from_secs(1)).unwrap();
        assert!(!bg_ran.load(Ordering::SeqCst));
    }
}
