use crate::error::{DomainError, ErrorCode};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
};

/// Directed dependency edge: `from` must execute before `to`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub reason: String,
}

impl Edge {
    pub fn new(from: impl Into<String>, to: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            reason: reason.into(),
        }
    }
}

/// Deterministic ID-stable Kahn topological sort with concrete labelled cycle diagnostics.
///
/// Reversing or shuffling `ids` and `edges` produces the exact same output order or cycle proof.
pub fn topo_sort(ids: &[String], edges: &[Edge]) -> Result<Vec<String>, DomainError> {
    let mut unique = BTreeSet::new();
    for id in ids {
        if id.trim().is_empty() {
            return Err(DomainError::validation("graph node id must not be empty"));
        }
        if !unique.insert(id.clone()) {
            return Err(DomainError::validation(format!(
                "duplicate graph node id `{id}`"
            )));
        }
    }

    let mut adj: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    for id in &unique {
        adj.insert(id.clone(), Vec::new());
        in_degree.insert(id.clone(), 0);
    }

    let mut sorted_edges: Vec<&Edge> = edges.iter().collect();
    sorted_edges.sort();
    sorted_edges.dedup_by(|a, b| a.from == b.from && a.to == b.to);

    for edge in sorted_edges {
        if !unique.contains(&edge.from) || !unique.contains(&edge.to) {
            return Err(DomainError::validation(format!(
                "graph edge references unknown node: {} -> {}",
                edge.from, edge.to
            )));
        }
        if edge.from == edge.to {
            return Err(DomainError::new(
                ErrorCode::ValidationFailed,
                format!(
                    "dependency cycle: {} --{}--> {}",
                    edge.from, edge.reason, edge.to
                ),
            ));
        }
        if let Some(list) = adj.get_mut(&edge.from) {
            list.push((edge.to.clone(), edge.reason.clone()));
        }
        if let Some(deg) = in_degree.get_mut(&edge.to) {
            *deg += 1;
        }
    }

    let mut ready: BinaryHeap<Reverse<String>> = BinaryHeap::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            ready.push(Reverse(id.clone()));
        }
    }

    let mut order = Vec::with_capacity(unique.len());
    while let Some(Reverse(id)) = ready.pop() {
        order.push(id.clone());
        if let Some(neighbors) = adj.get(&id) {
            for (next, _) in neighbors {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.push(Reverse(next.clone()));
                    }
                }
            }
        }
    }

    if order.len() != unique.len() {
        let proof = find_cycle(&unique, &adj, &in_degree);
        return Err(DomainError::new(
            ErrorCode::ValidationFailed,
            format!("dependency cycle: {proof}"),
        ));
    }

    Ok(order)
}

fn find_cycle(
    nodes: &BTreeSet<String>,
    adj: &BTreeMap<String, Vec<(String, String)>>,
    in_degree: &BTreeMap<String, usize>,
) -> String {
    let remaining: BTreeSet<&str> = nodes
        .iter()
        .filter(|id| in_degree.get(*id).copied().unwrap_or(0) > 0)
        .map(String::as_str)
        .collect();

    let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 0=unvisited, 1=visiting, 2=done
    let mut stack: Vec<(&str, String)> = Vec::new();

    fn dfs<'a>(
        u: &'a str,
        remaining: &BTreeSet<&'a str>,
        adj: &'a BTreeMap<String, Vec<(String, String)>>,
        state: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<(&'a str, String)>,
    ) -> Option<String> {
        state.insert(u, 1);
        if let Some(neighbors) = adj.get(u) {
            for (v, reason) in neighbors {
                let v_str = v.as_str();
                if !remaining.contains(v_str) {
                    continue;
                }
                stack.push((u, reason.clone()));
                match state.get(v_str).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|(n, _)| *n == v_str).unwrap_or(0);
                        let mut parts = Vec::new();
                        for (from, why) in &stack[start..] {
                            parts.push(format!("{from} --{why}--> "));
                        }
                        parts.push(v_str.to_owned());
                        return Some(parts.concat());
                    }
                    0 => {
                        if let Some(found) = dfs(v_str, remaining, adj, state, stack) {
                            return Some(found);
                        }
                    }
                    _ => {}
                }
                stack.pop();
            }
        }
        state.insert(u, 2);
        None
    }

    for &node in &remaining {
        if state.get(node).copied().unwrap_or(0) == 0
            && let Some(cycle) = dfs(node, &remaining, adj, &mut state, &mut stack)
        {
            return cycle;
        }
    }
    "unresolved cycle".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topo_sort_is_deterministic_regardless_of_input_order() {
        let ids_a = vec!["c".into(), "a".into(), "b".into(), "d".into()];
        let edges_a = vec![
            Edge::new("a", "b", "requires(x)"),
            Edge::new("a", "c", "requires(y)"),
            Edge::new("b", "d", "after(b)"),
        ];
        let mut ids_b = ids_a.clone();
        ids_b.reverse();
        let mut edges_b = edges_a.clone();
        edges_b.reverse();

        let order_a = topo_sort(&ids_a, &edges_a).unwrap();
        let order_b = topo_sort(&ids_b, &edges_b).unwrap();
        assert_eq!(order_a, vec!["a", "b", "c", "d"]);
        assert_eq!(order_a, order_b);
    }

    #[test]
    fn topo_sort_reports_concrete_labelled_cycle() {
        let ids = vec!["dom.a".into(), "dom.b".into(), "dom.c".into()];
        let edges = vec![
            Edge::new("dom.a", "dom.b", "requires(b)"),
            Edge::new("dom.b", "dom.c", "requires(c)"),
            Edge::new("dom.c", "dom.a", "after(a)"),
        ];
        let err = topo_sort(&ids, &edges).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert!(
            err.detail.contains(
                "dom.a --requires(b)--> dom.b --requires(c)--> dom.c --after(a)--> dom.a"
            ),
            "unexpected cycle diagnostic: {}",
            err.detail
        );
    }
}
