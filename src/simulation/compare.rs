//! Compare the independent validator and VM results. Keep one precise JSON
//! pointer per divergent field, even if an entire array shifted.
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn short(value: Option<&Value>) -> Value {
    match value {
        None => json!({"missing":true}),
        Some(Value::Array(items)) => json!({"arrayLength":items.len()}),
        Some(Value::Object(object)) => json!({"objectFields":object.len()}),
        Some(Value::String(s)) if s.len() > 200 => json!({
            "bytes":s.len(), "sha256":hex::encode(Sha256::digest(s.as_bytes())),
            "prefix":s.chars().take(80).collect::<String>(),
        }),
        Some(v) => v.clone(),
    }
}

fn child(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}

fn first_diff(path: String, validator: Option<&Value>, local: Option<&Value>) -> Option<Value> {
    if validator == local {
        return None;
    }
    match (validator, local) {
        (Some(Value::Object(a)), Some(Value::Object(b))) => {
            for key in a.keys().chain(b.keys().filter(|key| !a.contains_key(*key))) {
                if let Some(diff) = first_diff(child(&path, key), a.get(key), b.get(key)) {
                    return Some(diff);
                }
            }
        }
        (Some(Value::Array(a)), Some(Value::Array(b))) => {
            for i in 0..a.len().max(b.len()) {
                if let Some(diff) = first_diff(format!("{path}/{i}"), a.get(i), b.get(i)) {
                    return Some(diff);
                }
            }
        }
        _ => {}
    }
    Some(json!({"path":path, "validator":short(validator), "local":short(local)}))
}

pub fn compare(validator: &Value, local: &Value) -> Result<Value> {
    let slot = validator["context"]["slot"]
        .as_u64()
        .context("missing validator slot")?;
    ensure!(
        local["context"]["slot"] == slot,
        "cannot compare results at different slots"
    );
    let expected = validator["value"]
        .as_object()
        .context("missing validator result")?;
    let actual = local["value"].as_object().context("missing local result")?;
    let fields: BTreeSet<_> = expected
        .keys()
        .chain(actual.keys().filter(|key| *key != "trace"))
        .collect();
    let differences = fields
        .iter()
        .filter_map(|key| first_diff(child("/value", key), expected.get(*key), actual.get(*key)))
        .collect::<Vec<_>>();
    Ok(json!({
        "slot":slot, "apiVersion":validator["context"]["apiVersion"], "fields":fields,
        "matched":differences.is_empty(), "differences":differences,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_null_from_absent_and_never_attests_a_different_bank() {
        let reference = json!({
            "context":{"slot":100},
            "value":{"accounts":[{"owner":"abc"}],"fee":null,"err":null}
        });
        let mut actual = reference.clone();
        actual["value"]["trace"] = json!({"stepCount":1000});
        assert_eq!(compare(&reference, &actual).unwrap()["matched"], true);
        actual["value"]["accounts"][0]["owner"] = json!("def");
        actual["value"].as_object_mut().unwrap().remove("fee");
        let result = compare(&reference, &actual).unwrap();
        assert_eq!(result["matched"], false);
        assert_eq!(result["differences"][0]["path"], "/value/accounts/0/owner");
        assert_eq!(result["differences"][1]["local"], json!({"missing":true}));
        actual["context"]["slot"] = json!(101);
        assert!(compare(&reference, &actual).is_err());
    }
}
