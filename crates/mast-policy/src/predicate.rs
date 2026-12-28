//! Which arguments a rule's constraints accept, and how two such sets relate. Lets a policy
//! comparison tell a moved condition from an unchanged one without evaluating calls.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::evaluator::Constraints;

/// The arguments satisfying some constraints, in a canonical form: equal sets of accepted
/// values compare equal however they were written. Values are kept as JSON text.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Predicate {
    /// Keys that must hold one of these values.
    values: BTreeMap<String, BTreeSet<String>>,
    /// Keys that must hold a string starting like this: JSON text without the closing quote.
    prefixes: BTreeMap<String, String>,
    forbidden: BTreeSet<String>,
}

fn json_prefix(prefix: &str) -> String {
    let mut text = Value::from(prefix).to_string();
    text.pop();
    text
}

/// Canonicalizes a JSON value to match [`serde_json::Value`] equality: floating `-0.0` equals
/// `0.0`, while integers and floats stay distinct (`0 != 0.0`).
fn canonical_json_value(value: &Value) -> Value {
    match value {
        Value::Number(number)
            if number.as_i64().is_none()
                && number.as_u64().is_none()
                && number.as_f64() == Some(0.0) =>
        {
            Value::from(0.0_f64)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), canonical_json_value(v)))
                .collect(),
        ),
        _ => value.clone(),
    }
}

fn canonical_json_text(value: &Value) -> String {
    canonical_json_value(value).to_string()
}

impl Predicate {
    /// `None` if no arguments can satisfy the constraints.
    pub(crate) fn new(constraints: &Constraints) -> Option<Self> {
        let mut out = Self {
            forbidden: constraints.forbidden_keys.iter().cloned().collect(),
            ..Self::default()
        };
        let equal = constraints
            .arg_equals
            .iter()
            .map(|(key, value)| (key, BTreeSet::from([canonical_json_text(value)])));
        let allowed = constraints.arg_allowed_values.iter().map(|(key, values)| {
            (
                key,
                values
                    .iter()
                    .map(canonical_json_text)
                    .collect::<BTreeSet<_>>(),
            )
        });
        for (key, values) in equal.chain(allowed) {
            out.require_values(key, values);
        }
        for (key, prefix) in &constraints.arg_prefix {
            out.prefixes.insert(key.clone(), json_prefix(prefix));
        }
        out.normalized()
    }

    fn require_values(&mut self, key: &str, values: BTreeSet<String>) {
        self.values
            .entry(key.to_owned())
            .and_modify(|old| old.retain(|value| values.contains(value)))
            .or_insert(values);
    }

    fn normalized(mut self) -> Option<Self> {
        let values = &mut self.values;
        self.prefixes
            .retain(|key, prefix| match values.get_mut(key) {
                Some(values) => {
                    values.retain(|value| value.starts_with(prefix.as_str()));
                    false
                }
                None => true,
            });
        let required =
            |key: &String| self.values.contains_key(key) || self.prefixes.contains_key(key);
        let satisfiable = self.values.values().all(|values| !values.is_empty())
            && !self.forbidden.iter().any(required);
        satisfiable.then_some(self)
    }

    /// The arguments satisfying both, or `None` if there are none.
    pub(crate) fn and(&self, other: &Self) -> Option<Self> {
        let mut out = self.clone();
        for (key, values) in &other.values {
            out.require_values(key, values.clone());
        }
        for (key, prefix) in &other.prefixes {
            match out.prefixes.get_mut(key) {
                Some(own) if prefix.starts_with(own.as_str()) => own.clone_from(prefix),
                Some(own) if own.starts_with(prefix.as_str()) => {}
                Some(_) => return None,
                None => {
                    out.prefixes.insert(key.clone(), prefix.clone());
                }
            }
        }
        out.forbidden.extend(other.forbidden.iter().cloned());
        out.normalized()
    }

    fn implies_values(&self, key: &str, allowed: &BTreeSet<String>) -> bool {
        self.values
            .get(key)
            .is_some_and(|values| values.is_subset(allowed))
    }

    fn implies_prefix(&self, key: &str, prefix: &str) -> bool {
        match self.values.get(key) {
            Some(values) => values.iter().all(|value| value.starts_with(prefix)),
            None => self
                .prefixes
                .get(key)
                .is_some_and(|own| own.starts_with(prefix)),
        }
    }

    /// Whether everything `self` accepts, `other` accepts too.
    pub(crate) fn implies(&self, other: &Self) -> bool {
        other
            .values
            .iter()
            .all(|(key, values)| self.implies_values(key, values))
            && other
                .prefixes
                .iter()
                .all(|(key, prefix)| self.implies_prefix(key, prefix))
            && other.forbidden.is_subset(&self.forbidden)
    }

    /// Whether some arguments in `self` escape every one of `others`, none of which `self`
    /// implies. `false` means unknown, not no.
    ///
    /// Keys `self` does not pin to listed values can hold something nobody mentioned, which
    /// defeats every requirement on them at once. What is left are predicates that differ only
    /// in the pinned keys, and one of those alone cannot cover `self` without being implied.
    pub(crate) fn escapes(&self, others: &[&Self]) -> bool {
        let undefeated = others.iter().filter(|other| {
            let free = |key: &String| !self.values.contains_key(key);
            let defeated = other
                .values
                .iter()
                .any(|(key, values)| free(key) && !self.implies_values(key, values))
                || other
                    .prefixes
                    .iter()
                    .any(|(key, prefix)| free(key) && !self.implies_prefix(key, prefix))
                || other
                    .forbidden
                    .iter()
                    .any(|key| free(key) && !self.forbidden.contains(key));
            !defeated
        });
        undefeated.count() <= 1
    }

    /// How much work comparing it is.
    pub(crate) fn size(&self) -> usize {
        1 + self.values.values().map(BTreeSet::len).sum::<usize>()
            + self.prefixes.len()
            + self.forbidden.len()
    }
}
