//! The diff of a table by row identity, shared by the Connections and the
//! Rules table. Nothing here knows Slint.

use std::{collections::HashSet, hash::Hash};

/// One change to the window's row model.
#[derive(Debug, Clone, PartialEq)]
pub enum Op<'a, R> {
    Remove(usize),
    Set(usize, &'a R),
    Push(&'a R),
    /// Replace every row at once: new options, or many rows gone. The
    /// scroll position may reset.
    Reset(&'a [R]),
}

/// More rows gone than this in one snapshot: one [`Op::Reset`] instead of
/// a removal per row (each costs O(rows) in the model).
pub const MAX_REMOVALS: usize = 64;

/// Turns `rows` into `new` and calls `apply` for each change: removes the
/// rows whose `id` is gone, rewrites the slots whose row changed and
/// appends the rest. With `reset`, or more than [`MAX_REMOVALS`] rows
/// gone, one [`Op::Reset`] replaces all rows.
pub fn update<R: PartialEq, K: Eq + Hash>(
    rows: &mut Vec<R>,
    new: Vec<R>,
    reset: bool,
    id: impl Fn(&R) -> K,
    mut apply: impl FnMut(Op<R>),
) {
    let keep: HashSet<K> = new.iter().map(&id).collect();
    let gone: Vec<usize> = (0..rows.len())
        .filter(|&i| !keep.contains(&id(&rows[i])))
        .collect();
    if reset || gone.len() > MAX_REMOVALS {
        *rows = new;
        apply(Op::Reset(rows));
        return;
    }
    for &i in gone.iter().rev() {
        apply(Op::Remove(i));
    }
    rows.retain(|r| keep.contains(&id(r)));
    for (i, r) in new.into_iter().enumerate() {
        match rows.get(i) {
            Some(old) if *old == r => {}
            Some(_) => {
                rows[i] = r;
                apply(Op::Set(i, &rows[i]));
            }
            None => {
                rows.push(r);
                apply(Op::Push(&rows[i]));
            }
        }
    }
}
