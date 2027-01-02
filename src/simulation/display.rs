//! A compact view of the same report returned to JSON clients.
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

fn rows(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

// Program logs, labels and embedded strings can contain terminal escapes.
pub fn safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control()
            || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.extend(ch.escape_debug());
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn operator(name: &str) -> &str {
    match name.strip_prefix("signed_").unwrap_or(name) {
        "equal" => "==",
        "not_equal" => "!=",
        "greater_than" => ">",
        "greater_or_equal" => ">=",
        "less_than" => "<",
        "less_or_equal" => "<=",
        "bit_set" => "&",
        _ => name,
    }
}

fn decision(event: &Value) -> String {
    let branch = &event["branch"];
    let edge = match branch["taken"].as_bool() {
        Some(true) => "jump",
        Some(false) => "fall through",
        None => "next",
    };
    let condition = branch["pseudocodeCondition"]
        .as_bool()
        .map_or(String::new(), |value| format!("  (C test {value})"));
    let mut detail = format!(
        "{} {} {}  →  {edge} to PC {}{condition}",
        text(&branch["left"]),
        operator(text(&branch["operator"])),
        text(&branch["right"]),
        event["nextPc"]
    );
    for (side, label) in [("leftSource", "left"), ("rightSource", "right")] {
        let source = &branch[side];
        if let Some(step) = source["step"].as_u64() {
            detail.push_str(&format!(
                "  {label} from {} at #{step}",
                source_name(source)
            ));
        }
    }
    detail
}

fn source_name(source: &Value) -> String {
    let mut label = text(&source["region"]).to_owned();
    if let Some(index) = source["accountIndex"].as_u64() {
        label = format!("account [{index}]");
    }
    if let Some(field) = source["field"].as_str() {
        label.push_str(&format!(" {field}+{}", source["offset"]));
    }
    label
}

fn memory(access: &Value) -> String {
    let label = source_name(&access["source"]);
    let value = access["value"].as_str().unwrap_or("unavailable");
    format!(
        "{label}    {} bytes at {} = {value}",
        access["bytes"],
        text(&access["address"])
    )
}

fn location(site: &Value) -> String {
    let mut title = format!("PC {}  {}", site["pc"], safe(text(&site["function"])));
    if let Some(n) = site["line"].as_u64() {
        title.push_str(&format!(
            "  pseudocode.c:{n}  {}",
            safe(text(&site["pseudocode"]))
        ));
    } else {
        title.push_str(&format!(
            "  {}",
            safe(
                site["statement"]
                    .as_str()
                    .or_else(|| site["assembly"].as_str())
                    .unwrap_or_else(|| text(&site["instructionHex"]))
            )
        ));
    }
    title
}

pub fn write(mut out: impl Write, report: &Value, print_steps: bool) -> io::Result<()> {
    let value = &report["value"];
    let trace = &value["trace"];
    let failure = &trace["failure"];
    let status = if value["err"].is_null() {
        "SUCCESS"
    } else {
        "FAILED"
    };
    let fee = value["fee"]
        .as_u64()
        .map_or("no fee charged".to_owned(), |n| format!("fee {n} lamports"));
    writeln!(
        out,
        "{status}    slot {} ({})    {} CU    {fee}",
        report["context"]["slot"],
        text(&trace["commitment"]),
        value["unitsConsumed"]
    )?;
    if let Some(slot) = trace["originalTransactionSlot"].as_u64() {
        writeln!(
            out,
            "Fetched transaction from slot {slot}. Re-executed against the captured bank."
        )?;
    }
    if let Some(limit) = trace["budget"]["computeUnitLimit"].as_u64() {
        let budget = &trace["budget"];
        writeln!(
            out,
            "Budget    {limit} CU    {} / {} account bytes    {} lamports priority fee",
            value["loadedAccountsDataSize"],
            budget["loadedAccountsDataSizeLimit"],
            budget["priorityFeeLamports"]
        )?;
    }
    if trace["signatureVerification"] == false {
        writeln!(out, "Signatures unchecked. No transaction was submitted.")?;
    }
    let comparison = &trace["comparison"];
    if let Some(matched) = comparison["matched"].as_bool() {
        if matched {
            writeln!(
                out,
                "Validator matched all {} result fields at this slot.",
                rows(&comparison["fields"]).len()
            )?;
        } else {
            writeln!(out, "VALIDATOR MISMATCH")?;
            for diff in rows(&comparison["differences"]) {
                writeln!(
                    out,
                    "  {}    validator {}    local {}",
                    safe(text(&diff["path"])),
                    safe(&diff["validator"].to_string()),
                    safe(&diff["local"].to_string())
                )?;
            }
        }
    }
    if !failure.is_null() {
        writeln!(
            out,
            "\n{}    {}",
            text(&failure["stage"]),
            safe(text(&failure["message"]))
        )?;
        if failure["invocationStack"].is_null() {
            if let Some(program) = failure["programId"].as_str() {
                writeln!(out, "  ix {}    {program}", failure["instructionIndex"])?;
            }
            if let Some(payer) = failure["feePayer"].as_str() {
                writeln!(
                    out,
                    "  payer {payer}    {} lamports",
                    failure["payerLamports"]
                )?;
            }
        }
        if failure["rolledBack"] == true {
            writeln!(out, "  Transaction writes rolled back. The balance changes below include any fee and durable nonce advance.")?;
        }
        for frame in rows(&failure["invocationStack"]) {
            write!(out, "  ↳ {}", text(&frame["programId"]))?;
            if let Some(pc) = frame["lastPc"].as_u64() {
                write!(out, "  PC {pc}")?;
            }
            writeln!(out)?;
        }
        for item in ["runtimeReason", "hint", "account"] {
            if let Some(s) = failure[item].as_str() {
                writeln!(out, "  {}", safe(s))?;
            }
        }
        for item in ["knownError", "anchorLog"] {
            let info = &failure[item];
            if let Some(name) = info["name"].as_str() {
                write!(out, "  {}    {}", safe(name), safe(text(&info["message"])))?;
                if let Some(account) = info["account"].as_str() {
                    write!(out, "    account {}", safe(account))?;
                }
                writeln!(out)?;
            }
        }
        for inferred in rows(&failure["inferredErrorSites"]) {
            writeln!(
                out,
                "  possible error site   {}",
                location(&inferred["location"])
            )?;
        }
        for log in rows(&failure["logEvidence"]) {
            writeln!(out, "  │ {}", safe(text(log)))?;
        }
        if !failure["callerLocation"].is_null() {
            writeln!(out, "  CPI from {}", location(&failure["callerLocation"]))?;
        }
        for site in rows(&failure["activeCalls"]) {
            writeln!(out, "  call   {}", location(site))?;
        }
        if !failure["lastLocation"].is_null() {
            writeln!(out, "  last   {}", location(&failure["lastLocation"]))?;
        }
        if failure["lastMemory"].is_object() {
            writeln!(out, "  access   {}", memory(&failure["lastMemory"]))?;
        }
        for event in rows(&failure["decisions"]) {
            writeln!(
                out,
                "  test   PC {}  {}    {}",
                event["pc"],
                decision(event),
                safe(text(&event["location"]["statement"]))
            )?;
        }
    }
    let mut ids = BTreeMap::new();
    let frames = rows(&trace["frames"]);
    if !frames.is_empty() {
        writeln!(out, "\nInvocations")?;
        for f in frames {
            let id = f["id"].as_u64().unwrap_or_default();
            let program = text(&f["programId"]);
            ids.insert(id, program);
            let depth = f["depth"].as_u64().unwrap_or(1).saturating_sub(1);
            let indent = "  ".repeat(depth as usize);
            write!(
                out,
                "  {indent}ix {}  f{id}  {program}",
                f["instructionIndex"]
            )?;
            if let Some(label) = f["instructionLog"].as_str() {
                write!(out, "  {}", safe(label))?;
            } else if let Some(label) = f["decoded"]["parsed"]["type"].as_str() {
                write!(
                    out,
                    "  {}.{}",
                    safe(text(&f["decoded"]["program"])),
                    safe(label)
                )?;
            } else if let Some(handler) = rows(&f["handlers"]).first() {
                write!(out, "  ~{}", safe(text(&handler["name"])))?;
            }
            if let Some(pc) = f["callerPc"].as_u64() {
                write!(out, "  from PC {pc}")?;
            }
            if let Some(cu) = f["unitsConsumed"].as_u64() {
                write!(out, "  {cu} CU")?;
            }
            if let Some(pc) = f["lastPc"].as_u64() {
                write!(out, "  {} steps  last PC {pc}", f["stepCount"])?;
            }
            if f["failure"].is_string() {
                write!(out, "  FAILED")?;
            }
            writeln!(out)?;
            if trace["level"] == "full" {
                writeln!(out, "  {indent}    data 0x{}", text(&f["dataHex"]))?;
                for account in rows(&f["accounts"]) {
                    let access = if account["writable"] == true {
                        "write"
                    } else {
                        "read"
                    };
                    let signer = if account["signer"] == true {
                        " signer"
                    } else {
                        ""
                    };
                    writeln!(
                        out,
                        "  {indent}    [{}] {}  {access}{signer}",
                        account["index"],
                        text(&account["address"])
                    )?;
                }
            }
        }
    }
    for (field, label) in [
        ("accountChanges", "Simulated account changes"),
        (
            "rolledBackChanges",
            "Discarded changes observed before rollback",
        ),
    ] {
        let changes = rows(&trace[field]);
        if changes.is_empty() {
            continue;
        }
        writeln!(out, "\n{label}")?;
        for change in changes {
            write!(
                out,
                "  {}  {} lamports",
                text(&change["address"]),
                text(&change["lamportDelta"])
            )?;
            if change["before"].is_null() {
                write!(out, "  created")?;
            }
            if change["after"].is_null() {
                write!(out, "  closed")?;
            }
            if let Some(offset) = change["firstDataChange"]["offset"].as_u64() {
                write!(out, "  data changed at byte {offset}")?;
            }
            writeln!(out)?;
            if let Some(delta) = change["token"]["uiAmountDelta"].as_str() {
                let token = &change["token"];
                let mint = token["after"]["mint"]
                    .as_str()
                    .unwrap_or_else(|| text(&token["before"]["mint"]));
                writeln!(out, "    {delta} tokens    mint {mint}")?;
            }
        }
    }
    if trace["level"] != "summary" && !rows(&value["logs"]).is_empty() {
        writeln!(out, "\nRuntime logs")?;
        for (index, line) in rows(&value["logs"]).iter().enumerate() {
            writeln!(out, "  {index:>3}  {}", safe(text(line)))?;
        }
    }
    if !value["returnData"].is_null() {
        writeln!(
            out,
            "\nReturn data from {}  {} (base64)",
            text(&value["returnData"]["programId"]),
            text(&value["returnData"]["data"][0])
        )?;
    }
    if trace["stepCount"].as_u64().is_some_and(|n| n > 0) {
        writeln!(
            out,
            "\nExecution    {} steps    {} matching    {} {}",
            trace["stepCount"],
            trace["matchingSteps"],
            rows(&trace["steps"]).len(),
            if print_steps {
                "shown"
            } else {
                "in trace.html"
            }
        )?;
        let events = if print_steps {
            rows(&trace["steps"])
        } else {
            &[]
        };
        for event in events {
            let frame = event["frame"].as_u64().unwrap_or_default();
            let pc = event["pc"].as_u64().unwrap_or_default();
            let site = &trace["programs"][ids[&frame]]["sources"][pc.to_string()];
            let code = site["pseudocode"]
                .as_str()
                .or_else(|| site["statement"].as_str())
                .or_else(|| site["assembly"].as_str())
                .unwrap_or_else(|| text(&site["instructionHex"]));
            let note = if !event["branch"].is_null() {
                decision(event)
            } else if let Some(id) = event["cpiFrame"].as_u64() {
                format!("CPI → f{id}")
            } else if let Some(r0) = event["r0"].as_str() {
                format!("return {r0}")
            } else if event["kind"] == "call" || event["kind"] == "jump" {
                event["nextPc"]
                    .as_u64()
                    .map(|pc| format!("→ PC {pc}"))
                    .unwrap_or_default()
            } else if let Some(name) = event["syscall"].as_str() {
                let args = rows(&event["arguments"])
                    .iter()
                    .map(text)
                    .collect::<Vec<_>>()
                    .join(", ");
                let result = event["result"]
                    .as_str()
                    .map_or(String::new(), |r| format!(" → {r}"));
                format!("{name}({args}){result}")
            } else if event["memory"].is_object() {
                memory(&event["memory"])
            } else {
                String::new()
            };
            write!(
                out,
                "  #{:<6} f{frame:<3} PC {pc:<7} ",
                event["step"].as_u64().unwrap_or_default()
            )?;
            if !note.is_empty() {
                write!(out, "{note}    ")?;
            }
            if let Some(line) = site["line"].as_u64() {
                write!(out, "L{line}  ")?;
            }
            writeln!(out, "{}", safe(code))?;
            if let Some(regs) = event["registers"].as_array() {
                write!(out, "             ")?;
                for (i, reg) in regs.iter().enumerate() {
                    write!(out, "r{i}={} ", text(reg))?;
                }
                writeln!(out)?;
            }
        }
        if let Some(next) = trace["nextOffset"].as_u64() {
            writeln!(out, "  Continue on the same snapshot with --offset {next}")?;
        }
    }
    for warning in rows(&trace["warnings"]) {
        writeln!(out, "Warning   {}", safe(text(warning)))?;
    }
    Ok(())
}
