//! Shortest dependency chains via BFS from importer/root nodes.

use std::collections::{HashMap, VecDeque};

use pkgw_model::{ChainLink, Relation};

#[derive(Default)]
pub struct DepGraph<'a> {
    pub edges: HashMap<&'a str, Vec<&'a str>>,
    /// node id → (name, version) for chain display
    pub labels: HashMap<&'a str, (&'a str, &'a str)>,
}

impl<'a> DepGraph<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Relation of every reachable node given the direct dependency node ids.
    pub fn relations(&self, direct: &[&'a str]) -> HashMap<&'a str, Relation> {
        let mut parent: HashMap<&'a str, Option<&'a str>> = HashMap::new();
        let mut q = VecDeque::new();
        for d in direct {
            if parent.insert(d, None).is_none() {
                q.push_back(*d);
            }
        }
        while let Some(n) = q.pop_front() {
            for &m in self.edges.get(n).map(Vec::as_slice).unwrap_or(&[]) {
                if !parent.contains_key(m) {
                    parent.insert(m, Some(n));
                    q.push_back(m);
                }
            }
        }
        let mut out = HashMap::new();
        for (&node, &p) in &parent {
            let rel = match p {
                None => Relation::Direct,
                Some(_) => {
                    let mut chain = Vec::new();
                    let mut cur = p;
                    while let Some(c) = cur {
                        let (n, v) = self.labels.get(c).copied().unwrap_or((c, ""));
                        chain.push(ChainLink {
                            name: n.into(),
                            version: v.into(),
                        });
                        cur = parent.get(c).copied().flatten();
                        if chain.len() > 256 {
                            break;
                        }
                    }
                    chain.reverse();
                    Relation::Transitive { paths: vec![chain] }
                }
            };
            out.insert(node, rel);
        }
        out
    }
}
