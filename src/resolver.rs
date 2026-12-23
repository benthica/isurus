//! Deterministic SemVer dependency resolver for registry packages.
//!
//! One version is selected per package name. The solver prefers a still-valid
//! lock pin, otherwise tries candidates in descending SemVer precedence and
//! backtracks when a later transitive constraint invalidates a choice.

use crate::semver::{Version, VersionReq};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct Candidate {
    pub name: String,
    pub version: Version,
    /// Alias (== package name in v1) -> raw SemVer requirement.
    pub dependencies: BTreeMap<String, String>,
    /// True when a verified sibling `.yank` revocation record exists.
    pub yanked: bool,
}

pub trait PackageProvider {
    fn versions(&self, name: &str) -> Result<Vec<Candidate>, String>;
}

#[derive(Debug, Clone)]
pub struct Resolution {
    pub selected: BTreeMap<String, Candidate>,
    /// Pinned lockfile versions that were selected despite being yanked.
    #[allow(dead_code)]
    pub yanked_pins: Vec<(String, Version)>,
}

#[derive(Debug, Clone)]
pub enum SolveError {
    Conflict(String),
    Cycle(String),
    Provider(String),
}

#[derive(Debug, Clone)]
struct Constraint {
    req: VersionReq,
    raw: String,
    from: Option<String>,
}

#[derive(Debug, Clone)]
struct State {
    selected: BTreeMap<String, Candidate>,
    constraints: BTreeMap<String, Vec<Constraint>>,
    edges: BTreeMap<String, BTreeSet<String>>,
}

impl State {
    fn new() -> Self {
        Self {
            selected: BTreeMap::new(),
            constraints: BTreeMap::new(),
            edges: BTreeMap::new(),
        }
    }

    fn add_constraint(&mut self, package: &str, req: VersionReq, raw: String, from: Option<String>) {
        self.constraints
            .entry(package.to_string())
            .or_default()
            .push(Constraint { req, raw, from });
    }

    fn package_conflict(&self, package: &str) -> Option<String> {
        let constraints = self.constraints.get(package)?;
        let selected = self.selected.get(package)?;
        let failing: Vec<&Constraint> = constraints
            .iter()
            .filter(|c| !c.req.matches(&selected.version))
            .collect();
        if failing.is_empty() {
            return None;
        }
        let reqs: Vec<String> = constraints
            .iter()
            .map(|c| {
                format!(
                    "{} (from {})",
                    c.raw,
                    c.from.as_deref().unwrap_or("root")
                )
            })
            .collect();
        Some(format!(
            "package '{}' selected at {} does not satisfy requirements: {}",
            package,
            selected.version,
            reqs.join(", ")
        ))
    }

    fn find_selected_conflict(&self) -> Option<String> {
        for package in self.selected.keys() {
            if let Some(msg) = self.package_conflict(package) {
                return Some(msg);
            }
        }
        None
    }

    fn next_unselected(&self) -> Option<String> {
        self.constraints
            .keys()
            .find(|name| !self.selected.contains_key(*name))
            .cloned()
    }

    fn path_exists(&self, from: &str, to: &str) -> Option<Vec<String>> {
        let mut stack: Vec<(String, Vec<String>)> = vec![(from.to_string(), vec![from.to_string()])];
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some((cur, path)) = stack.pop() {
            if cur == to {
                return Some(path);
            }
            if !seen.insert(cur.clone()) {
                continue;
            }
            if let Some(nexts) = self.edges.get(&cur) {
                for next in nexts.iter().rev() {
                    let mut np = path.clone();
                    np.push(next.clone());
                    stack.push((next.clone(), np));
                }
            }
        }
        None
    }

    fn find_cycle(&self) -> Option<Vec<String>> {
        fn dfs(
            node: &str,
            edges: &BTreeMap<String, BTreeSet<String>>,
            visiting: &mut Vec<String>,
            done: &mut BTreeSet<String>,
        ) -> Option<Vec<String>> {
            if let Some(pos) = visiting.iter().position(|n| n == node) {
                let mut cycle = visiting[pos..].to_vec();
                cycle.push(node.to_string());
                return Some(cycle);
            }
            if done.contains(node) {
                return None;
            }
            visiting.push(node.to_string());
            if let Some(nexts) = edges.get(node) {
                for next in nexts {
                    if let Some(cycle) = dfs(next, edges, visiting, done) {
                        return Some(cycle);
                    }
                }
            }
            visiting.pop();
            done.insert(node.to_string());
            None
        }

        let mut done = BTreeSet::new();
        for node in self.edges.keys() {
            let mut visiting = Vec::new();
            if let Some(cycle) = dfs(node, &self.edges, &mut visiting, &mut done) {
                return Some(cycle);
            }
        }
        None
    }
}

struct Search<'a> {
    provider: &'a dyn PackageProvider,
    pins: &'a BTreeMap<String, Version>,
    candidates: BTreeMap<String, Vec<Candidate>>,
}

impl<'a> Search<'a> {
    fn candidates_for(&mut self, name: &str) -> Result<Vec<Candidate>, SolveError> {
        if let Some(v) = self.candidates.get(name) {
            return Ok(v.clone());
        }
        let mut list = self
            .provider
            .versions(name)
            .map_err(SolveError::Provider)?;
        list.retain(|c| c.name == name);
        list.sort_by(|a, b| b.version.cmp(&a.version));
        self.candidates.insert(name.to_string(), list.clone());
        Ok(list)
    }

    fn solve(&mut self, state: State) -> Result<State, SolveError> {
        if let Some(conflict) = state.find_selected_conflict() {
            return Err(SolveError::Conflict(conflict));
        }
        let Some(next) = state.next_unselected() else {
            if let Some(cycle) = state.find_cycle() {
                return Err(SolveError::Cycle(cycle.join(" -> ")));
            }
            return Ok(state);
        };

        let candidates = self.candidates_for(&next)?;
        let constraints = state.constraints.get(&next).cloned().unwrap_or_default();
        let pin = self.pins.get(&next).cloned();
        let mut ordered: Vec<Candidate> = Vec::new();
        if let Some(pin_ver) = &pin {
            if let Some(c) = candidates.iter().find(|c| &c.version == pin_ver) {
                ordered.push(c.clone());
            }
        }
        for c in &candidates {
            if pin.as_ref() == Some(&c.version) {
                continue;
            }
            if c.yanked {
                continue;
            }
            ordered.push(c.clone());
        }
        if ordered.is_empty() {
            return Err(SolveError::Conflict(format!(
                "no versions of package '{}' are available in the registry",
                next
            )));
        }

        let mut last_err: Option<SolveError> = None;
        for cand in ordered {
            let failing: Vec<&Constraint> = constraints
                .iter()
                .filter(|c| !c.req.matches(&cand.version))
                .collect();
            if !failing.is_empty() {
                let reqs: Vec<String> = constraints
                    .iter()
                    .map(|c| {
                        format!(
                            "{} (from {})",
                            c.raw,
                            c.from.as_deref().unwrap_or("root")
                        )
                    })
                    .collect();
                last_err = Some(SolveError::Conflict(format!(
                    "package '{}' has no version satisfying: {} (candidate {} rejected)",
                    next,
                    reqs.join(", "),
                    cand.version
                )));
                continue;
            }

            let mut deps: BTreeMap<String, VersionReq> = BTreeMap::new();
            let mut parse_err = false;
            for (dep_name, raw) in &cand.dependencies {
                match raw.parse::<VersionReq>() {
                    Ok(req) => {
                        deps.insert(dep_name.clone(), req);
                    }
                    Err(e) => {
                        last_err = Some(SolveError::Provider(format!(
                            "package '{}' {} has invalid dependency requirement '{}' for '{}': {}",
                            cand.name, cand.version, raw, dep_name, e
                        )));
                        parse_err = true;
                        break;
                    }
                }
            }
            if parse_err {
                continue;
            }

            // Reject cycles as soon as an edge closes a path back to this package.
            let mut cycle: Option<Vec<String>> = None;
            for dep in deps.keys() {
                if dep == &cand.name {
                    cycle = Some(vec![cand.name.clone(), cand.name.clone()]);
                    break;
                }
                if let Some(mut path) = state.path_exists(dep, &cand.name) {
                    path.insert(0, cand.name.clone());
                    cycle = Some(path);
                    break;
                }
            }
            if let Some(cycle) = cycle {
                last_err = Some(SolveError::Cycle(cycle.join(" -> ")));
                continue;
            }

            let mut next_state = state.clone();
            next_state.selected.insert(next.clone(), cand.clone());
            next_state
                .edges
                .insert(next.clone(), deps.keys().cloned().collect());
            for (dep_name, req) in &deps {
                let raw = cand.dependencies.get(dep_name).cloned().unwrap_or_default();
                next_state.add_constraint(dep_name, req.clone(), raw, Some(next.clone()));
            }
            match self.solve(next_state) {
                Ok(solution) => return Ok(solution),
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            SolveError::Conflict(format!("no version of package '{}' satisfies constraints", next))
        }))
    }
}

/// Resolves root requirements (alias/package name -> SemVer requirement string).
pub fn resolve(
    roots: &BTreeMap<String, String>,
    pins: &BTreeMap<String, Version>,
    provider: &dyn PackageProvider,
) -> Result<Resolution, SolveError> {
    let mut state = State::new();
    for (name, raw) in roots {
        let req = raw
            .parse::<VersionReq>()
            .map_err(|e| SolveError::Conflict(format!(
                "invalid root requirement '{}' for package '{}': {}",
                raw, name, e
            )))?;
        state.add_constraint(name, req, raw.clone(), None);
    }
    let mut search = Search {
        provider,
        pins,
        candidates: BTreeMap::new(),
    };
    let solved = search.solve(state)?;
    let yanked_pins: Vec<(String, Version)> = solved
        .selected
        .iter()
        .filter(|(_, c)| c.yanked)
        .map(|(name, c)| (name.clone(), c.version.clone()))
        .collect();
    Ok(Resolution {
        selected: solved.selected,
        yanked_pins,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct MemProvider {
        packages: BTreeMap<String, Vec<Candidate>>,
        calls: RefCell<Vec<String>>,
    }

    impl PackageProvider for MemProvider {
        fn versions(&self, name: &str) -> Result<Vec<Candidate>, String> {
            self.calls.borrow_mut().push(name.to_string());
            self.packages
                .get(name)
                .cloned()
                .ok_or_else(|| format!("unknown package '{}'", name))
        }
    }

    fn cand(name: &str, ver: &str, deps: &[(&str, &str)]) -> Candidate {
        Candidate {
            name: name.to_string(),
            version: ver.parse().unwrap(),
            dependencies: deps
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            yanked: false,
        }
    }

    fn reqs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn chooses_highest_matching_and_transitive() {
        let provider = MemProvider {
            packages: BTreeMap::from([
                (
                    "app".to_string(),
                    vec![
                        cand("app", "1.0.0", &[("lib", "^1.0")]),
                        cand("app", "2.0.0", &[("lib", "^1.0")]),
                    ],
                ),
                (
                    "lib".to_string(),
                    vec![
                        cand("lib", "1.0.0", &[("core", "^1.0")]),
                        cand("lib", "1.2.0", &[("core", "^1.0")]),
                        cand("lib", "2.0.0", &[("core", "^2.0")]),
                    ],
                ),
                (
                    "core".to_string(),
                    vec![cand("core", "1.0.0", &[]), cand("core", "2.0.0", &[])],
                ),
            ]),
            calls: RefCell::new(Vec::new()),
        };
        let sol = resolve(&reqs(&[("app", "^1.0")]), &BTreeMap::new(), &provider).unwrap();
        assert_eq!(sol.selected["app"].version.to_string(), "1.0.0");
        assert_eq!(sol.selected["lib"].version.to_string(), "1.2.0");
        assert_eq!(sol.selected["core"].version.to_string(), "1.0.0");
    }

    #[test]
    fn backtracks_on_diamond_conflict() {
        // a@2 needs shared ^2 while root needs shared ^1; a@1 needs shared ^1.
        let provider = MemProvider {
            packages: BTreeMap::from([
                (
                    "a".to_string(),
                    vec![
                        cand("a", "1.0.0", &[("shared", "^1.0")]),
                        cand("a", "2.0.0", &[("shared", "^2.0")]),
                    ],
                ),
                (
                    "shared".to_string(),
                    vec![cand("shared", "1.0.0", &[]), cand("shared", "2.0.0", &[])],
                ),
            ]),
            calls: RefCell::new(Vec::new()),
        };
        let sol = resolve(
            &reqs(&[("a", "^1.0"), ("shared", "^1.0")]),
            &BTreeMap::new(),
            &provider,
        )
        .unwrap();
        assert_eq!(sol.selected["a"].version.to_string(), "1.0.0");
        assert_eq!(sol.selected["shared"].version.to_string(), "1.0.0");
    }

    #[test]
    fn reuses_valid_lock_pin_and_ignores_invalid_pin() {
        let provider = MemProvider {
            packages: BTreeMap::from([(
                "a".to_string(),
                vec![cand("a", "1.0.0", &[]), cand("a", "1.2.0", &[])],
            )]),
            calls: RefCell::new(Vec::new()),
        };
        let pins = BTreeMap::from([("a".to_string(), "1.0.0".parse().unwrap())]);
        let sol = resolve(&reqs(&[("a", "^1.0")]), &pins, &provider).unwrap();
        assert_eq!(sol.selected["a"].version.to_string(), "1.0.0");

        let bad_pins = BTreeMap::from([("a".to_string(), "2.0.0".parse().unwrap())]);
        let sol2 = resolve(&reqs(&[("a", "^1.0")]), &bad_pins, &provider).unwrap();
        assert_eq!(sol2.selected["a"].version.to_string(), "1.2.0");
    }

    #[test]
    fn reports_conflict_and_cycle() {
        let provider = MemProvider {
            packages: BTreeMap::from([
                ("a".to_string(), vec![cand("a", "1.0.0", &[("b", "^1.0")])]),
                ("b".to_string(), vec![cand("b", "1.0.0", &[("a", "^1.0")])]),
                ("c".to_string(), vec![cand("c", "1.0.0", &[])]),
            ]),
            calls: RefCell::new(Vec::new()),
        };
        let cycle = resolve(&reqs(&[("a", "^1.0")]), &BTreeMap::new(), &provider).unwrap_err();
        assert!(matches!(cycle, SolveError::Cycle(_)), "{:?}", cycle);
        let conflict = resolve(&reqs(&[("c", "^2.0")]), &BTreeMap::new(), &provider).unwrap_err();
        assert!(matches!(conflict, SolveError::Conflict(_)), "{:?}", conflict);
    }

    #[test]
    fn skips_yanked_unless_pinned() {
        let mut yanked_12 = cand("a", "1.2.0", &[]);
        yanked_12.yanked = true;
        let provider = MemProvider {
            packages: BTreeMap::from([(
                "a".to_string(),
                vec![cand("a", "1.0.0", &[]), yanked_12],
            )]),
            calls: RefCell::new(Vec::new()),
        };
        let sol = resolve(&reqs(&[("a", "^1.0")]), &BTreeMap::new(), &provider).unwrap();
        assert_eq!(sol.selected["a"].version.to_string(), "1.0.0");
        assert!(sol.yanked_pins.is_empty());

        let pins = BTreeMap::from([("a".to_string(), "1.2.0".parse().unwrap())]);
        let sol_pinned = resolve(&reqs(&[("a", "^1.0")]), &pins, &provider).unwrap();
        assert_eq!(sol_pinned.selected["a"].version.to_string(), "1.2.0");
        assert_eq!(
            sol_pinned.yanked_pins,
            vec![("a".to_string(), "1.2.0".parse().unwrap())]
        );
    }
}
