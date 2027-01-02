//! Optional, portable trace viewer. Include only the selected page, logs and
//! nearby source lines. It works under file:// with no network access.
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use solana_address::Address;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufWriter, Write},
    path::Path,
};

const TEMPLATE: &str = include_str!("viewer.html");
const MARKER: &str = "<!--REPORT-->";

#[derive(Serialize)]
struct Page<'a> {
    slot: &'a Value,
    units: &'a Value,
    fee: &'a Value,
    logs: &'a Value,
    trace: &'a Value,
    lines: BTreeMap<&'a str, BTreeMap<usize, String>>,
}

impl<'a> Page<'a> {
    fn load(dir: &Path, report: &'a Value) -> Result<Self> {
        let value = &report["value"];
        let trace = &value["trace"];
        let mut lines = BTreeMap::new();
        for (id, image) in trace["programs"].as_object().into_iter().flatten() {
            let Some(hash) = image["pseudocodeSha256"].as_str() else {
                continue;
            };
            let mut wanted = BTreeSet::new();
            for site in image["sources"]
                .as_object()
                .into_iter()
                .flat_map(|s| s.values())
            {
                if let Some(n) = site["line"].as_u64() {
                    let n = n as usize;
                    wanted.extend(n.saturating_sub(5)..=n + 5);
                }
            }
            if wanted.is_empty() {
                continue;
            }
            // Refuse to show lines from another version of the program if
            // another run is writing to the same output directory.
            let key = id.parse::<Address>()?;
            let code = fs::read_to_string(dir.join(key.to_string()).join("pseudocode.c"))?;
            ensure!(
                hex::encode(Sha256::digest(code.as_bytes())) == hash,
                "pseudocode changed while exporting {key}"
            );
            let window = code
                .lines()
                .enumerate()
                .filter(|(i, _)| wanted.contains(&(i + 1)))
                .map(|(i, line)| (i + 1, line.to_owned()))
                .collect();
            lines.insert(id.as_str(), window);
        }
        Ok(Self {
            slot: &report["context"]["slot"],
            units: &value["unitsConsumed"],
            fee: &value["fee"],
            logs: &value["logs"],
            trace,
            lines,
        })
    }
}

fn render(mut out: impl Write, page: &Page<'_>) -> Result<()> {
    let (head, tail) = TEMPLATE
        .split_once(MARKER)
        .context("missing HTML report marker")?;
    out.write_all(head.as_bytes())?;
    // Script elements use HTML raw-text parsing even for application/json.
    // Escaping every '<' prevents a program log or label from ending it.
    let json = serde_json::to_string(page)?;
    let mut chunks = json.split('<');
    out.write_all(chunks.next().unwrap_or_default().as_bytes())?;
    for chunk in chunks {
        out.write_all(br"\u003c")?;
        out.write_all(chunk.as_bytes())?;
    }
    out.write_all(tail.as_bytes())?;
    out.flush()?;
    Ok(())
}

pub fn write(dir: &Path, report: &Value) -> Result<()> {
    let page = Page::load(dir, report)?;
    let output = BufWriter::new(fs::File::create(dir.join("trace.html"))?);
    render(output, &page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn program_text_is_data_and_the_page_omits_returned_account_payloads() {
        let untrusted = "</ScRiPt><script>alert(42)</script><!-- & <>";
        let result = json!({"context":{"slot":1}, "value":{
            "trace":{"level":"summary"}, "logs":[untrusted], "accounts":["secret payload"]
        }});
        let mut bytes = vec![];
        render(&mut bytes, &Page::load(Path::new("."), &result).unwrap()).unwrap();
        let page = String::from_utf8(bytes).unwrap();
        assert!(!page.contains("secret payload"));
        assert!(!page.contains(untrusted));
        let (head, tail) = TEMPLATE.split_once(MARKER).unwrap();
        let data = page.strip_prefix(head).unwrap().strip_suffix(tail).unwrap();
        assert!(!data.contains('<'));
        assert_eq!(
            serde_json::from_str::<Value>(data).unwrap()["logs"][0],
            untrusted
        );
    }
}
