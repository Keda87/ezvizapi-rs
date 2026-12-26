//! Pagelist collection and merge rules, ported from `pyezvizapi/cloud/pagination.py`.

use crate::error::{Error, Result};
use serde_json::{Map, Value};
use std::collections::HashSet;

/// Upper bound on pages fetched per collection.
pub const MAX_PAGELIST_PAGES: usize = 1000;

fn err(message: &'static str) -> Error {
    Error::Api {
        code: None,
        message,
    }
}

/// Recursively merges objects, concatenates arrays, and otherwise prefers `b`.
/// A top-level `null` yields the other operand, as in `pyezvizapi`.
pub fn deep_merge(a: Value, b: Value) -> Value {
    match (a, b) {
        (Value::Null, b) => b,
        (a, Value::Null) => a,
        (Value::Object(mut a), Value::Object(b)) => {
            for (key, new) in b {
                let merged = match a.remove(&key) {
                    Some(old) => merge_member(old, new),
                    None => new,
                };
                a.insert(key, merged);
            }
            Value::Object(a)
        }
        (Value::Array(mut a), Value::Array(b)) => {
            a.extend(b);
            Value::Array(a)
        }
        (_, b) => b,
    }
}

/// Member rule: nested `null`s are plain values (the later one wins).
fn merge_member(old: Value, new: Value) -> Value {
    match (&old, &new) {
        (Value::Object(_), Value::Object(_)) | (Value::Array(_), Value::Array(_)) => {
            deep_merge(old, new)
        }
        _ => new,
    }
}

fn has_next(page: &Map<String, Value>) -> Result<bool> {
    match page.get("hasNext") {
        None => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(Value::Number(n)) if n.as_i64() == Some(0) => Ok(false),
        Some(Value::Number(n)) if n.as_i64() == Some(1) => Ok(true),
        Some(_) => Err(err("invalid pagelist hasNext flag")),
    }
}

fn is_falsy(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

fn has_page_flag(payload: &Value) -> bool {
    match payload.get("page").and_then(|page| page.get("hasNext")) {
        Some(Value::Bool(_)) => true,
        Some(Value::Number(n)) => matches!(n.as_i64(), Some(0 | 1)),
        _ => false,
    }
}

/// `(missing hasNext flag, devices without resources)` as `_page_issues`.
fn page_issues(payload: &Value) -> (bool, bool) {
    let devices = payload.get("deviceInfos").is_some_and(|v| !is_falsy(v));
    (
        !has_page_flag(payload),
        devices && payload.get("resourceInfos").is_none(),
    )
}

/// Wraps a page fetch for the device inventory (`recover_inventory=True`): a
/// page without an explicit `hasNext`, or with devices but no resources, is
/// fetched once more (one retry for the whole scan); a page still lacking the
/// flag is an error instead of a silently truncated inventory.
pub fn recover_inventory(
    mut fetch: impl FnMut(u32) -> Result<Value>,
) -> impl FnMut(u32) -> Result<Value> {
    let mut retry_available = true;
    move |offset| {
        let mut payload = fetch(offset)?;
        let mut issues = page_issues(&payload);
        if retry_available && (issues.0 || issues.1) {
            retry_available = false;
            payload = fetch(offset)?;
            issues = page_issues(&payload);
        }
        if issues.0 {
            return Err(err(
                "device inventory page requires an explicit hasNext flag",
            ));
        }
        Ok(payload)
    }
}

/// Fetches pages (`fetch(offset)`) until `hasNext` is false and merges them.
/// Fails on malformed flags, empty or repeated non-final pages, and after
/// [`MAX_PAGELIST_PAGES`] pages.
pub fn collect_pagelist(
    mut fetch: impl FnMut(u32) -> Result<Value>,
    limit: u32,
    mut offset: u32,
) -> Result<Value> {
    if limit == 0 {
        return Err(err("pagelist limit must be positive"));
    }
    let mut pages: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..MAX_PAGELIST_PAGES {
        let payload = fetch(offset)?;
        let Value::Object(object) = &payload else {
            return Err(err("invalid pagelist data section"));
        };
        let flag = match object.get("page") {
            None | Some(Value::Null) => false,
            Some(Value::Object(page)) => has_next(page)?,
            Some(_) => return Err(err("invalid pagelist page metadata")),
        };
        let progress: Map<String, Value> = object
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "page" | "meta"))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        if flag && progress.values().all(is_falsy) {
            return Err(err("pagelist returned an empty non-final page"));
        }
        // Maps are sorted, so equal pages serialise identically.
        let fingerprint =
            serde_json::to_string(&progress).map_err(|_| err("invalid pagelist data"))?;
        if !seen.insert(fingerprint) {
            return Err(err("pagelist repeated a page without progress"));
        }
        pages.push(payload);
        if !flag {
            // Right fold, matching the historical recursive merge.
            let mut result = pages.pop().expect("a page was just pushed");
            while let Some(previous) = pages.pop() {
                result = deep_merge(previous, result);
            }
            return Ok(result);
        }
        offset = offset
            .checked_add(limit)
            .ok_or_else(|| err("pagelist offset overflow"))?;
    }
    Err(err("pagelist exceeded its maximum page count"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(pages: Vec<Value>) -> Result<Value> {
        let mut it = pages.into_iter();
        collect_pagelist(|_| Ok(it.next().expect("fetched too many pages")), 30, 0)
    }

    #[test]
    fn merge_concatenates_lists_and_recurses_objects() {
        let merged = deep_merge(
            json!({"l": [1], "o": {"a": 1, "k": "old"}, "s": "x"}),
            json!({"l": [2], "o": {"b": 2, "k": "new"}, "s": "y"}),
        );
        assert_eq!(
            merged,
            json!({"l": [1, 2], "o": {"a": 1, "b": 2, "k": "new"}, "s": "y"})
        );
    }

    #[test]
    fn nested_null_overrides_but_top_level_null_yields_other() {
        assert_eq!(
            deep_merge(json!({"a": 1}), json!({"a": null})),
            json!({"a": null})
        );
        assert_eq!(deep_merge(Value::Null, json!([1])), json!([1]));
        assert_eq!(deep_merge(json!([1]), Value::Null), json!([1]));
    }

    #[test]
    fn collects_until_has_next_is_false_with_advancing_offsets() {
        let mut offsets = Vec::new();
        let mut pages = vec![
            json!({"page": {"hasNext": false}, "deviceInfos": [{"s": "b"}]}),
            json!({"page": {"hasNext": true}, "deviceInfos": [{"s": "a"}]}),
        ];
        let merged = collect_pagelist(
            |offset| {
                offsets.push(offset);
                Ok(pages.pop().unwrap())
            },
            30,
            0,
        )
        .unwrap();
        assert_eq!(offsets, [0, 30]);
        assert_eq!(merged["deviceInfos"], json!([{"s": "a"}, {"s": "b"}]));
        assert_eq!(merged["page"]["hasNext"], json!(false));
    }

    #[test]
    fn integer_flags_are_accepted_and_garbage_is_rejected() {
        assert!(run(vec![json!({"page": {"hasNext": 0}, "A": [1]})]).is_ok());
        assert!(run(vec![json!({"page": {"hasNext": "yes"}, "A": [1]})]).is_err());
        assert!(run(vec![json!({"page": {"hasNext": 2}, "A": [1]})]).is_err());
        assert!(run(vec![json!({"page": 5})]).is_err());
    }

    #[test]
    fn empty_non_final_page_is_rejected() {
        let result = run(vec![json!({"page": {"hasNext": true}, "A": [], "B": {}})]);
        assert!(result.is_err());
    }

    #[test]
    fn repeated_page_is_rejected() {
        let page = json!({"page": {"hasNext": true}, "A": [1]});
        assert!(run(vec![page.clone(), page]).is_err());
    }

    #[test]
    fn offsets_never_overflow_and_limit_must_be_positive() {
        let page = |_: u32| Ok(json!({"page": {"hasNext": true}, "A": [1]}));
        assert!(collect_pagelist(page, 0, 0).is_err());
        let mut calls = 0;
        let result = collect_pagelist(
            |_| {
                calls += 1;
                Ok(json!({"page": {"hasNext": true}, "A": [calls]}))
            },
            30,
            u32::MAX - 10,
        );
        assert!(result.is_err());
        assert_eq!(calls, 1, "the overflow stops the scan before another fetch");
    }

    fn inventory(pages: Vec<Value>) -> (Result<Value>, usize) {
        let mut served = 0;
        let mut it = pages.into_iter();
        let result = collect_pagelist(
            recover_inventory(|_| {
                served += 1;
                Ok(it.next().expect("fetched too many pages"))
            }),
            30,
            0,
        );
        (result, served)
    }

    #[test]
    fn inventory_retries_a_page_without_has_next_once_then_rejects() {
        let bare = json!({"meta": {"code": 200}, "deviceInfos": [{"s": "a"}], "resourceInfos": []});
        let good =
            json!({"page": {"hasNext": false}, "deviceInfos": [{"s": "a"}], "resourceInfos": []});
        let (result, served) = inventory(vec![bare.clone(), good]);
        assert!(result.is_ok());
        assert_eq!(served, 2);
        let (result, served) = inventory(vec![bare.clone(), bare]);
        assert!(result.is_err(), "no explicit hasNext is never a final page");
        assert_eq!(served, 2);
    }

    #[test]
    fn inventory_retries_devices_without_resources_but_accepts_them_when_still_missing() {
        let partial = json!({"page": {"hasNext": false}, "deviceInfos": [{"s": "a"}]});
        let (result, served) = inventory(vec![partial.clone(), partial]);
        assert!(result.is_ok());
        assert_eq!(served, 2);
    }

    #[test]
    fn inventory_has_one_retry_for_the_whole_scan() {
        let bare = json!({"deviceInfos": [], "resourceInfos": [], "A": [1]});
        let first = json!({"page": {"hasNext": true}, "A": [0], "resourceInfos": []});
        let (result, served) = inventory(vec![first, bare.clone(), bare]);
        assert!(result.is_err());
        assert_eq!(served, 3);
    }

    #[test]
    fn page_count_is_bounded() {
        let mut n = 0;
        let result = collect_pagelist(
            |_| {
                n += 1;
                Ok(json!({"page": {"hasNext": true}, "A": [n]}))
            },
            1,
            0,
        );
        assert!(result.is_err());
        assert_eq!(n, MAX_PAGELIST_PAGES);
    }
}
