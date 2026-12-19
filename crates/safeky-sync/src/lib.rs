// SPDX-License-Identifier: GPL-3.0-or-later
//! Causal multi-value registers for Safeky's P2P sync model.
//!
//! Status: M1 work in progress. This crate implements the state-based merge
//! semantics described in `docs/sync-protocol.md` § 3. It has no dependencies
//! and no I/O. Serialization, digests, signing and sync sessions are added in
//! later steps.
//!
//! Core rules:
//! - A [`CausalContext`] records every dot a replica has ever seen.
//! - A [`Register`] holds the currently active entries `(dot, value)`.
//! - On merge, an entry is dropped only if the other side has seen its dot
//!   and no longer has that dot active (i.e. it was superseded).
//! - Concurrent values are kept. Same dot with a different value is treated
//!   as equivocation and rejected.
//! - Merge never silently discards a secret by last-write-wins.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// 128-bit random device identifier.
pub type DeviceId = [u8; 16];

/// Unique identifier of a single replica update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dot {
    pub device: DeviceId,
    pub counter: u64,
}

impl fmt::Display for Dot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", hex_device(&self.device), self.counter)
    }
}

fn hex_device(device: &DeviceId) -> String {
    let mut out = String::with_capacity(32);
    for byte in device {
        use fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Version vector of all dots a replica has seen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CausalContext {
    seen: BTreeMap<DeviceId, u64>,
}

impl CausalContext {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Highest counter seen for `device`, or 0 if none.
    #[must_use]
    pub fn get(&self, device: &DeviceId) -> u64 {
        self.seen.get(device).copied().unwrap_or(0)
    }

    /// True if the dot is covered by this context.
    #[must_use]
    pub fn has_seen(&self, dot: &Dot) -> bool {
        self.get(&dot.device) >= dot.counter
    }

    /// Allocate the next local dot and record it in the context.
    pub fn next_dot(&mut self, device: DeviceId) -> Dot {
        let next = self
            .get(&device)
            .checked_add(1)
            .expect("device counter overflow");
        self.seen.insert(device, next);
        Dot {
            device,
            counter: next,
        }
    }

    /// Component-wise maximum of two contexts.
    #[must_use]
    pub fn merge(&self, other: &Self) -> Self {
        let mut seen = self.seen.clone();
        for (device, counter) in &other.seen {
            let entry = seen.entry(*device).or_insert(0);
            if *counter > *entry {
                *entry = *counter;
            }
        }
        Self { seen }
    }

    /// Entries of the context, sorted by device ID.
    pub fn iter(&self) -> impl Iterator<Item = (&DeviceId, &u64)> {
        self.seen.iter()
    }

    /// Rebuild a context from serialized `(device, counter)` entries.
    /// Zero counters are rejected; duplicate entries are merged by maximum.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (DeviceId, u64)>,
    ) -> Result<Self, MergeError> {
        let mut seen = BTreeMap::new();
        for (device, counter) in entries {
            if counter == 0 {
                return Err(MergeError::ZeroCounter(Dot { device, counter }));
            }
            let entry = seen.entry(device).or_insert(0);
            if counter > *entry {
                *entry = counter;
            }
        }
        Ok(Self { seen })
    }
}

/// Lifecycle of an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lifecycle {
    Active,
    Deleted,
}

/// A set of active `(dot, value)` entries. Empty registers are invalid and
/// never produced by the merge functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Register<T> {
    entries: BTreeMap<Dot, T>,
}

impl<T> Register<T> {
    fn singleton(dot: Dot, value: T) -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(dot, value);
        Self { entries }
    }

    pub fn entries(&self) -> impl Iterator<Item = (&Dot, &T)> {
        self.entries.iter()
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.entries.values()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_dot(&self, dot: &Dot) -> bool {
        self.entries.contains_key(dot)
    }

    pub fn get(&self, dot: &Dot) -> Option<&T> {
        self.entries.get(dot)
    }

    /// Rebuild a register from serialized `(dot, value)` entries.
    /// Empty registers, zero counters and duplicate dots are rejected.
    pub fn from_entries(entries: impl IntoIterator<Item = (Dot, T)>) -> Result<Self, MergeError> {
        let mut out = BTreeMap::new();
        for (dot, value) in entries {
            if dot.counter == 0 {
                return Err(MergeError::ZeroCounter(dot));
            }
            if out.insert(dot, value).is_some() {
                return Err(MergeError::Equivocation(dot));
            }
        }
        if out.is_empty() {
            return Err(MergeError::EmptyRegister);
        }
        Ok(Self { entries: out })
    }
}

/// Reasons a record can be rejected during validation/merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeError {
    /// A dot with counter 0 is invalid.
    ZeroCounter(Dot),
    /// A register contains a dot that is not covered by its own context.
    DotNotInOwnContext(Dot),
    /// Two entries use the same dot with different values.
    Equivocation(Dot),
    /// A merged register would be empty.
    EmptyRegister,
    /// One side has seen a field's dot but no longer has the field at all.
    InconsistentField { field: String, dot: Dot },
    /// Local counter would overflow `u64`.
    CounterOverflow(DeviceId),
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCounter(dot) => write!(f, "zero counter in dot {dot}"),
            Self::DotNotInOwnContext(dot) => {
                write!(f, "dot {dot} is not covered by its own causal context")
            }
            Self::Equivocation(dot) => write!(f, "equivocation for dot {dot}"),
            Self::EmptyRegister => write!(f, "merged register is empty"),
            Self::InconsistentField { field, dot } => write!(
                f,
                "field {field:?} is missing on one side although dot {dot} was seen"
            ),
            Self::CounterOverflow(device) => {
                write!(f, "counter overflow for device {}", hex_device(device))
            }
        }
    }
}

impl std::error::Error for MergeError {}

fn validate_entry(context: &CausalContext, dot: &Dot) -> Result<(), MergeError> {
    if dot.counter == 0 {
        return Err(MergeError::ZeroCounter(*dot));
    }
    if !context.has_seen(dot) {
        return Err(MergeError::DotNotInOwnContext(*dot));
    }
    Ok(())
}

fn insert_checked<T: Clone + PartialEq>(
    out: &mut BTreeMap<Dot, T>,
    dot: Dot,
    value: &T,
) -> Result<(), MergeError> {
    if let Some(existing) = out.get(&dot) {
        if existing != value {
            return Err(MergeError::Equivocation(dot));
        }
        return Ok(());
    }
    out.insert(dot, value.clone());
    Ok(())
}

/// Merge two register states using the given causal contexts.
fn merge_register<T: Clone + PartialEq>(
    a_ctx: &CausalContext,
    a: &Register<T>,
    b_ctx: &CausalContext,
    b: &Register<T>,
) -> Result<Register<T>, MergeError> {
    let mut out = BTreeMap::new();

    for (dot, value) in a.entries() {
        validate_entry(a_ctx, dot)?;
        // B has seen this dot and no longer has it active => B superseded it.
        if b_ctx.has_seen(dot) && !b.contains_dot(dot) {
            continue;
        }
        insert_checked(&mut out, *dot, value)?;
    }

    for (dot, value) in b.entries() {
        validate_entry(b_ctx, dot)?;
        // A has seen this dot and no longer has it active => A superseded it.
        if a_ctx.has_seen(dot) && !a.contains_dot(dot) {
            continue;
        }
        insert_checked(&mut out, *dot, value)?;
    }

    if out.is_empty() {
        return Err(MergeError::EmptyRegister);
    }
    Ok(Register { entries: out })
}

/// Validate a register that comes from one side only.
fn validate_single_register<T>(
    ctx: &CausalContext,
    register: &Register<T>,
) -> Result<(), MergeError> {
    if register.is_empty() {
        return Err(MergeError::EmptyRegister);
    }
    for dot in register.entries.keys() {
        validate_entry(ctx, dot)?;
    }
    Ok(())
}

/// An item with causal metadata, a lifecycle register and one multi-value
/// register per field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemDoc<T> {
    context: CausalContext,
    lifecycle: Register<Lifecycle>,
    fields: BTreeMap<String, Register<T>>,
}

impl<T: Clone + PartialEq> ItemDoc<T> {
    /// Create a new active item. The creating device gets dot `(device, 1)`
    /// for the lifecycle; fields can be added with [`Self::update_field`].
    pub fn new(device: DeviceId) -> Self {
        let mut context = CausalContext::new();
        let dot = context.next_dot(device);
        Self {
            context,
            lifecycle: Register::singleton(dot, Lifecycle::Active),
            fields: BTreeMap::new(),
        }
    }

    /// Replace a field's value with a new local dot. Previous values of that
    /// field are superseded; other fields are untouched.
    ///
    /// An edit also writes a fresh `Active` lifecycle dot. Editing an item is
    /// an assertion that it exists, so a concurrent delete and edit surface as
    /// a lifecycle conflict instead of silently letting delete win.
    pub fn update_field(&mut self, device: DeviceId, field: impl Into<String>, value: T) -> Dot {
        let dot = self.context.next_dot(device);
        self.fields
            .insert(field.into(), Register::singleton(dot, value));
        let active_dot = self.context.next_dot(device);
        self.lifecycle = Register::singleton(active_dot, Lifecycle::Active);
        dot
    }

    /// Delete the item locally (new lifecycle dot).
    pub fn delete(&mut self, device: DeviceId) -> Dot {
        let dot = self.context.next_dot(device);
        self.lifecycle = Register::singleton(dot, Lifecycle::Deleted);
        dot
    }

    /// Restore or resolve a delete/edit conflict locally.
    pub fn restore(&mut self, device: DeviceId) -> Dot {
        let dot = self.context.next_dot(device);
        self.lifecycle = Register::singleton(dot, Lifecycle::Active);
        dot
    }

    /// Rebuild an item document from serialized parts. Every active dot must
    /// be covered by the context; empty fields/registers are rejected.
    pub fn from_parts(
        context: CausalContext,
        lifecycle: Register<Lifecycle>,
        fields: BTreeMap<String, Register<T>>,
    ) -> Result<Self, MergeError> {
        for dot in lifecycle.entries.keys() {
            validate_entry(&context, dot)?;
        }
        for (name, register) in &fields {
            if name.is_empty() {
                return Err(MergeError::InconsistentField {
                    field: name.clone(),
                    dot: Dot {
                        device: [0u8; 16],
                        counter: 0,
                    },
                });
            }
            if register.is_empty() {
                return Err(MergeError::EmptyRegister);
            }
            for dot in register.entries.keys() {
                validate_entry(&context, dot)?;
            }
        }
        Ok(Self {
            context,
            lifecycle,
            fields,
        })
    }

    #[must_use]
    pub fn context(&self) -> &CausalContext {
        &self.context
    }

    #[must_use]
    pub fn lifecycle(&self) -> &Register<Lifecycle> {
        &self.lifecycle
    }

    /// True if all active lifecycle entries say `Deleted`. Concurrent deletes
    /// on two devices produce two dots but no conflict: the item is deleted.
    #[must_use]
    pub fn is_deleted(&self) -> bool {
        self.lifecycle
            .values()
            .all(|value| *value == Lifecycle::Deleted)
    }

    /// True if all active lifecycle entries say `Active`.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.lifecycle
            .values()
            .all(|value| *value == Lifecycle::Active)
    }

    /// True if delete and edit/restore happened concurrently (both `Deleted`
    /// and `Active` are present). The user must resolve the conflict.
    #[must_use]
    pub fn has_lifecycle_conflict(&self) -> bool {
        !self.is_deleted() && !self.is_active()
    }

    pub fn field_names(&self) -> impl Iterator<Item = &String> {
        self.fields.keys()
    }

    pub fn field_register(&self, field: &str) -> Option<&Register<T>> {
        self.fields.get(field)
    }

    /// Zeroize all stored field values and drop them from the document.
    pub fn zeroize_values(&mut self)
    where
        T: zeroize::Zeroize,
    {
        for register in self.fields.values_mut() {
            for value in register.entries.values_mut() {
                value.zeroize();
            }
        }
        self.fields.clear();
    }

    /// All currently active values for a field, in deterministic dot order.
    pub fn field_values(&self, field: &str) -> Vec<&T> {
        self.fields
            .get(field)
            .map(|register| register.values().collect())
            .unwrap_or_default()
    }

    /// True if the field currently has more than one concurrent value.
    #[must_use]
    pub fn has_field_conflict(&self, field: &str) -> bool {
        self.fields
            .get(field)
            .is_some_and(|register| register.len() > 1)
    }

    /// Merge two valid item states. Fails closed on malformed records,
    /// equivocation or empty registers.
    pub fn merge(&self, other: &Self) -> Result<Self, MergeError> {
        let context = self.context.merge(&other.context);

        let lifecycle = merge_register(
            &self.context,
            &self.lifecycle,
            &other.context,
            &other.lifecycle,
        )?;

        let mut fields = BTreeMap::new();
        let names: BTreeSet<&String> = self.fields.keys().chain(other.fields.keys()).collect();

        for name in names {
            let merged = match (self.fields.get(name), other.fields.get(name)) {
                (Some(a), Some(b)) => merge_register(&self.context, a, &other.context, b)?,
                (Some(a), None) => {
                    validate_single_register(&self.context, a)?;
                    for dot in a.entries.keys() {
                        if other.context.has_seen(dot) {
                            return Err(MergeError::InconsistentField {
                                field: name.clone(),
                                dot: *dot,
                            });
                        }
                    }
                    a.clone()
                }
                (None, Some(b)) => {
                    validate_single_register(&other.context, b)?;
                    for dot in b.entries.keys() {
                        if self.context.has_seen(dot) {
                            return Err(MergeError::InconsistentField {
                                field: name.clone(),
                                dot: *dot,
                            });
                        }
                    }
                    b.clone()
                }
                (None, None) => unreachable!("field name came from one of the maps"),
            };
            fields.insert(name.clone(), merged);
        }

        Ok(Self {
            context,
            lifecycle,
            fields,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: DeviceId = [0xA1; 16];
    const B: DeviceId = [0xB2; 16];
    const C: DeviceId = [0xC3; 16];

    fn doc(device: DeviceId, field: &str, value: &str) -> ItemDoc<String> {
        let mut item = ItemDoc::new(device);
        item.update_field(device, field, value.to_owned());
        item
    }

    fn values(doc: &ItemDoc<String>, field: &str) -> Vec<String> {
        let mut values: Vec<String> = doc.field_values(field).into_iter().cloned().collect();
        values.sort();
        values
    }

    #[test]
    fn merging_same_unsuperseded_dot_keeps_value() {
        // Regression test for the M0 review finding: both sides have seen the
        // same dot and still have it active. It must survive the merge.
        let a = doc(A, "password", "same");
        let b = a.clone();
        let merged = a.merge(&b).unwrap();
        assert_eq!(values(&merged, "password"), vec!["same"]);
        assert_eq!(merged, a);
    }

    #[test]
    fn concurrent_field_updates_keep_both_values() {
        let a = doc(A, "password", "alpha");
        let b = doc(B, "password", "beta");
        let ab = a.merge(&b).unwrap();
        let ba = b.merge(&a).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(values(&ab, "password"), vec!["alpha", "beta"]);
        assert!(ab.has_field_conflict("password"));
    }

    #[test]
    fn causally_later_update_supersedes_earlier_value() {
        let old = doc(A, "password", "old");
        let mut new = old.clone();
        new.update_field(A, "password", "new".to_owned());
        let merged = new.merge(&old).unwrap();
        assert_eq!(values(&merged, "password"), vec!["new"]);
        assert_eq!(merged, new);
    }

    #[test]
    fn conflict_resolution_supersedes_all_concurrent_values() {
        let a = doc(A, "password", "alpha");
        let b = doc(B, "password", "beta");
        let mut c = a.merge(&b).unwrap();
        c.update_field(C, "password", "resolved".to_owned());
        let merged_again = c.merge(&a).unwrap().merge(&b).unwrap();
        assert_eq!(values(&merged_again, "password"), vec!["resolved"]);
        assert!(!merged_again.has_field_conflict("password"));
    }

    #[test]
    fn concurrent_delete_and_edit_is_a_conflict() {
        let mut a = doc(A, "password", "alpha");
        let mut b = a.clone();
        a.delete(A);
        b.update_field(B, "password", "changed".to_owned());
        let merged = a.merge(&b).unwrap();
        assert!(merged.has_lifecycle_conflict());
        assert!(!merged.is_deleted());
        assert_eq!(merged.lifecycle().len(), 2);
        assert_eq!(values(&merged, "password"), vec!["changed"]);
    }

    #[test]
    fn delete_after_seeing_edit_wins() {
        let mut a = doc(A, "password", "alpha");
        let mut b = a.clone();
        b.update_field(B, "password", "changed".to_owned());
        a = a.merge(&b).unwrap();
        a.delete(A);
        let merged = a.merge(&b).unwrap();
        assert!(merged.is_deleted());
        assert!(!merged.has_lifecycle_conflict());
        assert_eq!(values(&merged, "password"), vec!["changed"]);
    }

    #[test]
    fn concurrent_deletes_are_idempotent() {
        let mut a = doc(A, "password", "alpha");
        let mut b = a.clone();
        a.delete(A);
        b.delete(B);
        let merged = a.merge(&b).unwrap();
        assert!(merged.is_deleted());
        assert!(!merged.has_lifecycle_conflict());
        assert_eq!(merged.lifecycle().len(), 2);
        assert_eq!(merged.merge(&a).unwrap(), merged);
    }

    #[test]
    fn equivocation_is_rejected() {
        let a = doc(A, "password", "alpha");
        let mut b = a.clone();
        b.update_field(B, "password", "beta".to_owned());
        // Forge a concurrent value for the same dot as A's field value.
        let forged_dot = *a
            .field_register("password")
            .unwrap()
            .entries()
            .next()
            .unwrap()
            .0;
        // Make B's context cover A's dot so the entry is otherwise valid.
        b.context.seen.insert(forged_dot.device, forged_dot.counter);
        b.fields.insert(
            "password".into(),
            Register::singleton(forged_dot, "evil".to_owned()),
        );
        assert_eq!(a.merge(&b), Err(MergeError::Equivocation(forged_dot)));
    }

    #[test]
    fn dot_missing_from_own_context_is_rejected() {
        let a = doc(A, "password", "alpha");
        let lifecycle_dot = *a.lifecycle().entries().next().unwrap().0;
        // Remove the context while keeping the lifecycle entry in the register.
        let mut b = a.clone();
        b.context = CausalContext::new();
        assert_eq!(
            a.merge(&b),
            Err(MergeError::DotNotInOwnContext(lifecycle_dot))
        );
    }

    #[test]
    fn deleting_field_on_one_side_is_detected() {
        let a = doc(A, "password", "alpha");
        let mut b = a.clone();
        let dot = *a
            .field_register("password")
            .unwrap()
            .entries()
            .next()
            .unwrap()
            .0;
        b.fields.remove("password");
        assert_eq!(
            a.merge(&b),
            Err(MergeError::InconsistentField {
                field: "password".into(),
                dot
            })
        );
    }

    // Tiny deterministic RNG so the property test needs no external crates.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            (self.next() >> 32) % n
        }
    }

    fn random_doc(rng: &mut Lcg, device: DeviceId, steps: usize) -> ItemDoc<String> {
        let fields = ["title", "username", "password", "totp"];
        let values = ["v0", "v1", "v2", "v3"];
        let mut item = ItemDoc::new(device);
        for _ in 0..steps {
            match rng.below(7) {
                0 => {
                    item.delete(device);
                }
                1 => {
                    item.restore(device);
                }
                _ => {
                    let field = fields[rng.below(fields.len() as u64) as usize];
                    let value = values[rng.below(values.len() as u64) as usize];
                    item.update_field(device, field, value.to_owned());
                }
            }
        }
        item
    }

    #[test]
    fn random_merge_is_commutative_idempotent_and_associative() {
        let mut rng = Lcg(0x5eed_cafe_f00d_beef);
        for _ in 0..200 {
            let steps_a = 1 + rng.below(8) as usize;
            let a = random_doc(&mut rng, A, steps_a);
            let steps_b = 1 + rng.below(8) as usize;
            let b = random_doc(&mut rng, B, steps_b);
            let steps_c = 1 + rng.below(8) as usize;
            let c = random_doc(&mut rng, C, steps_c);

            // Commutativity
            let ab = a.merge(&b).unwrap();
            let ba = b.merge(&a).unwrap();
            assert_eq!(ab, ba);

            // Idempotence
            let aa = a.merge(&a).unwrap();
            assert_eq!(aa, a);
            assert_eq!(ab.merge(&ab).unwrap(), ab);

            // Associativity
            let left = ab.merge(&c).unwrap();
            let bc = b.merge(&c).unwrap();
            let right = a.merge(&bc).unwrap();
            assert_eq!(left, right);

            // All orders produce the same state.
            let mut orders = vec![
                a.merge(&b).unwrap().merge(&c).unwrap(),
                a.merge(&c).unwrap().merge(&b).unwrap(),
                b.merge(&c).unwrap().merge(&a).unwrap(),
                b.merge(&a).unwrap().merge(&c).unwrap(),
                c.merge(&a).unwrap().merge(&b).unwrap(),
                c.merge(&b).unwrap().merge(&a).unwrap(),
            ];
            let first = orders.remove(0);
            for other in orders {
                assert_eq!(first, other);
            }
        }
    }
}
