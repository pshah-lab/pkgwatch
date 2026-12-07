//! Transitive alias merging. Records that share any identifier (directly or through a chain of
//! aliases) describe one issue and become one [`AdvisoryGroup`]. `related` is deliberately NOT
//! merged — OSV defines it as "related but distinct".

use std::collections::{BTreeMap, BTreeSet, HashMap};

use pkgw_model::{Advisory, AdvisoryGroup, Untrusted};

fn rank(id: &str) -> u8 {
    if id.starts_with("MAL-") {
        0
    } else if id.starts_with("CVE-") {
        1
    } else if id.starts_with("GHSA-") {
        2
    } else if id.starts_with("PYSEC-") {
        3
    } else {
        4
    }
}

struct Dsu {
    parent: Vec<usize>,
}
impl Dsu {
    fn find(&mut self, x: usize) -> usize {
        if self.parent[x] != x {
            let r = self.find(self.parent[x]);
            self.parent[x] = r;
        }
        self.parent[x]
    }
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent[ra] = rb;
        }
    }
}

/// Group advisories; returns groups with the indices of their member records.
pub fn group(advisories: &[&Advisory]) -> Vec<(AdvisoryGroup, Vec<usize>)> {
    let mut dsu = Dsu {
        parent: (0..advisories.len()).collect(),
    };
    let mut owner: HashMap<&str, usize> = HashMap::new();
    for (i, a) in advisories.iter().enumerate() {
        for id in std::iter::once(a.id.as_str()).chain(a.aliases.iter().map(String::as_str)) {
            match owner.get(id) {
                Some(&j) => dsu.union(i, j),
                None => {
                    owner.insert(id, i);
                }
            }
        }
    }
    let mut buckets: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..advisories.len() {
        let r = dsu.find(i);
        buckets.entry(r).or_default().push(i);
    }
    let mut out: Vec<(AdvisoryGroup, Vec<usize>)> = buckets
        .into_values()
        .map(|members| {
            let mut ids: BTreeSet<String> = BTreeSet::new();
            let mut records: Vec<String> = Vec::new();
            for &m in &members {
                ids.insert(advisories[m].id.clone());
                ids.extend(advisories[m].aliases.iter().cloned());
                records.push(advisories[m].id.clone());
            }
            records.sort();
            let canonical = ids
                .iter()
                .min_by(|a, b| rank(a).cmp(&rank(b)).then(a.cmp(b)))
                .cloned()
                .unwrap_or_default();
            let summary = members
                .iter()
                .map(|&m| advisories[m])
                .min_by_key(|a| rank(&a.id))
                .map(|a| a.summary.clone())
                .unwrap_or_else(|| Untrusted::new(String::new()));
            let group = AdvisoryGroup {
                cves: ids
                    .iter()
                    .filter(|i| i.starts_with("CVE-"))
                    .cloned()
                    .collect(),
                is_malware: members.iter().any(|&m| advisories[m].is_malware()),
                canonical,
                records,
                ids: ids.into_iter().collect(),
                summary,
            };
            (group, members)
        })
        .collect();
    out.sort_by(|a, b| a.0.canonical.cmp(&b.0.canonical));
    out
}
