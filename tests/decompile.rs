//! Cross-check the public command outputs, including the text disassembler.
//! No RPC access, wallets, or deployed programs are required.

use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
};

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn analyze(so: &Path, out: &Path, label: bool) {
    for mode in ["reverse", "decompile"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sol-azy"));
        cmd.arg(mode)
            .arg("--bytecodes-file")
            .arg(so)
            .arg("--out-dir")
            .arg(out);
        if mode == "reverse" {
            cmd.args(["--mode", "disass"]);
        }
        if label {
            cmd.arg("--labeling");
        }
        run(&mut cmd);
    }
}

fn read_json(out: &Path, file: &str) -> Value {
    serde_json::from_slice(&fs::read(out.join(file)).unwrap()).unwrap()
}

#[derive(Default)]
struct Observed<'a> {
    mnemonics: BTreeMap<&'a str, usize>,
    syscalls: BTreeMap<&'a str, usize>,
    calls: BTreeMap<u64, u64>,
    unresolved: Vec<u64>,
    invokes: BTreeSet<u64>,
}

impl<'a> Observed<'a> {
    fn add(&mut self, other: &Self) {
        self.invokes.extend(&other.invokes);
        self.calls.extend(&other.calls);
        self.unresolved.extend(&other.unresolved);
        for (op, n) in &other.mnemonics {
            *self.mnemonics.entry(op).or_default() += n;
        }
        for (name, n) in &other.syscalls {
            *self.syscalls.entry(name).or_default() += n;
        }
    }

    fn check(&self, counts: &Value) {
        assert_eq!(
            counts["by_mnemonic"],
            serde_json::to_value(&self.mnemonics).unwrap()
        );
        assert_eq!(
            counts["by_syscall"],
            serde_json::to_value(&self.syscalls).unwrap()
        );
        assert_eq!(
            counts["instructions"],
            self.mnemonics.values().sum::<usize>()
        );
        assert_eq!(counts["cpi_calls"], self.invokes.len());
    }
}

fn check_disassembly(out: &Path) -> Value {
    let text = fs::read_to_string(out.join("disassembly.out")).unwrap();
    let mut lines = text.lines().filter_map(|line| line.strip_prefix("    "));
    let pseudocode = fs::read_to_string(out.join("decompiled.txt")).unwrap();
    let mut rendered_pcs = BTreeSet::new();
    for line in pseudocode
        .lines()
        .filter_map(|s| s.strip_prefix("        ["))
    {
        let (pc, _) = line.split_once("] ").unwrap();
        assert!(
            rendered_pcs.insert(pc.trim().parse::<u64>().unwrap()),
            "duplicate pseudocode PC {pc}"
        );
    }
    let ir = read_json(out, "semantic_ir.json");
    let index = read_json(out, "functions.json");
    assert_eq!(ir["counts"], index["counts"]);
    assert_eq!(ir["schema_version"], 2);
    assert_eq!(ir["schema_version"], index["schema_version"]);
    assert_eq!(ir["sbpf_version"], index["sbpf_version"]);
    let mut pc = 0;
    assert_eq!(index["instruction_handlers"], ir["instruction_handlers"]);
    assert_eq!(index["entrypoint_effects"], ir["entrypoint_effects"]);
    let mut observed = BTreeMap::new();
    let mut by_block = BTreeMap::new();
    let mut program = Observed::default();
    let base = ir["text_vm_address"].as_u64().unwrap();
    let functions = ir["functions"].as_array().unwrap();
    let names = functions
        .iter()
        .map(|f| (f["start_pc"].as_u64().unwrap(), f["name"].as_str().unwrap()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        functions.len(),
        index["functions"].as_array().unwrap().len()
    );
    for (function, summary) in functions.iter().zip(index["functions"].as_array().unwrap()) {
        assert_eq!(function["effects"], summary["effects"]);
        assert_eq!(
            function["handler_branch_pcs"],
            summary["handler_branch_pcs"]
        );
        assert_eq!(
            function["instruction_handlers"],
            summary["instruction_handlers"]
        );
        assert_eq!(function["start_pc"], pc);
        let current = observed.entry(pc).or_insert_with(Observed::default);
        let mut count = 0;
        for block in function["blocks"].as_array().unwrap() {
            assert_eq!(block["start_pc"], pc);
            let block_observations = by_block.entry(pc).or_insert_with(Observed::default);
            for stmt in block["statements"].as_array().unwrap() {
                let line = lines
                    .next()
                    .expect("more semantic statements than instructions");
                let assembly = stmt["assembly"].as_str().unwrap().trim_end();
                assert!(
                    line.strip_prefix(assembly)
                        .is_some_and(|tail| tail.is_empty() || tail.starts_with(' ')),
                    "different instruction at pc {pc}: {line} vs {assembly}"
                );
                let mnemonic = line.split_whitespace().next().unwrap();
                for histogram in [&mut program, &mut *current, &mut *block_observations] {
                    *histogram.mnemonics.entry(mnemonic).or_default() += 1;
                    if mnemonic == "syscall" {
                        let syscall = line.split_whitespace().nth(1).unwrap();
                        *histogram.syscalls.entry(syscall).or_default() += 1;
                        if syscall.starts_with("sol_invoke_signed_") {
                            histogram.invokes.insert(pc);
                        }
                    }
                }
                assert!(rendered_pcs.remove(&pc), "missing pseudocode PC {pc}");
                assert_eq!(stmt["pc"], pc);
                assert_eq!(stmt["evidence"][0]["start"], base + 8 * pc);
                let op = &stmt["operation"];
                match mnemonic {
                    "add64" | "sub64" | "mul64" | "div64" | "mod64" => {
                        assert_eq!(op["kind"], "arithmetic");
                        assert_eq!(op["width"], 64);
                    }
                    "call" => {
                        assert_eq!(op["kind"], "call");
                        let target = op["target"]["pc"].as_u64().unwrap();
                        assert_eq!(assembly, format!("call {}", names[&target]));
                        current.calls.insert(pc, target);
                        block_observations.calls.insert(pc, target);
                    }
                    "callx" => {
                        assert_eq!(op["kind"], "call");
                        assert_eq!(assembly, format!("callx r{}", op["target"]["register"]));
                        assert!(op["target_value"].is_object());
                        current.unresolved.push(pc);
                        block_observations.unresolved.push(pc);
                    }
                    "exit" => assert_eq!(op["kind"], "return"),
                    "syscall" if line.contains("sol_invoke_signed") => {
                        assert_eq!(op["kind"], "invoke")
                    }
                    "syscall" if matches!(assembly, "syscall abort" | "syscall sol_panic_") => {
                        assert_eq!(op["kind"], "terminate");
                        assert_eq!(
                            block["statements"].as_array().unwrap().last().unwrap()["pc"],
                            pc
                        );
                        assert!(block["successors"].as_array().unwrap().is_empty());
                    }
                    m if m.starts_with("ldx") => assert_eq!(op["kind"], "load"),
                    m if m.starts_with("st") => assert_eq!(op["kind"], "store"),
                    _ => {}
                }
                pc += if mnemonic == "lddw" { 2 } else { 1 };
                assert_eq!(stmt["evidence"][0]["end"], base + 8 * pc);
                count += 1;
            }
        }
        current.check(&summary["effects"]["counts"]);
        assert_eq!(
            summary["effects"]["unresolved_call_pcs"],
            serde_json::to_value(&current.unresolved).unwrap()
        );
        let edges = summary["effects"]["direct_calls"].as_array().unwrap();
        assert_eq!(current.calls.len(), edges.len());
        for edge in edges {
            assert_eq!(
                current.calls[&edge["pc"].as_u64().unwrap()],
                edge["target_pc"]
            );
        }
        assert_eq!(summary["total_low_operations"], count);
        assert_eq!(summary["semantic_statement_count"], count);
    }
    assert!(lines.next().is_none(), "semantic IR dropped instructions");
    assert!(rendered_pcs.is_empty(), "extra pseudocode statements");
    assert_eq!(ir["total_low_operations"], index["counts"]["instructions"]);
    program.check(&index["counts"]);
    // Traverse the observed calls independently. In particular, the handler
    // index must not inherit the effects of other callers of a shared helper.
    let indexed = index["instruction_handlers"].as_array().unwrap();
    assert!(indexed.iter().eq(functions
        .iter()
        .flat_map(|f| f["instruction_handlers"].as_array().unwrap())));
    assert_eq!(indexed.is_empty(), index["entrypoint_effects"].is_object());
    let entrypoint = index["entrypoint_pc"].as_u64().unwrap();
    let mut scopes = Vec::new();
    if indexed.is_empty() {
        scopes.push((entrypoint, &index["entrypoint_effects"], None));
    }
    for handler in indexed {
        let target = handler["target_pc"].as_u64().unwrap();
        let dispatcher = handler["dispatcher_pc"].as_u64().unwrap();
        let owner = functions
            .iter()
            .find(|f| f["start_pc"] == dispatcher)
            .unwrap();
        let blocks = owner["blocks"].as_array().unwrap();
        let branch = blocks
            .iter()
            .find(|b| {
                b["statements"].as_array().unwrap().last().unwrap()["pc"] == handler["branch_pc"]
            })
            .unwrap();
        assert!(branch["successors"]
            .as_array()
            .unwrap()
            .contains(&handler["match_block"]));
        let effects = &handler["effects"];
        if handler["target_kind"] == "function" {
            assert!(observed[&dispatcher].calls.values().any(|&pc| pc == target));
            scopes.push((target, effects, None));
        } else {
            assert_eq!(handler["target_kind"], "inline_block");
            assert_eq!(handler["match_block"], target);
            let mut inline = Observed::default();
            let mut pending = vec![target];
            let mut visited = BTreeSet::new();
            while let Some(pc) = pending.pop() {
                let b = blocks.iter().find(|b| b["start_pc"] == pc).unwrap();
                let last = b["statements"].as_array().unwrap().last().unwrap();
                if pc != target
                    && last["annotations"].as_array().is_some_and(|a| {
                        a.iter().any(|a| {
                            matches!(
                                a["operation"]["kind"].as_str(),
                                Some("instruction_dispatch" | "framework_dispatch")
                            )
                        })
                    })
                {
                    continue;
                }
                if visited.insert(pc) {
                    inline.add(&by_block[&pc]);
                    pending.extend(
                        b["successors"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|n| n.as_u64().unwrap()),
                    );
                }
            }
            assert_eq!(
                effects["inline_block_pcs"],
                serde_json::to_value(visited).unwrap()
            );
            scopes.push((dispatcher, effects, Some(inline)));
        }
    }
    for (root, effects, inline) in scopes {
        let scope = |pc: u64| {
            if pc == root {
                inline.as_ref().unwrap_or(&observed[&pc])
            } else {
                &observed[&pc]
            }
        };
        scope(root).check(&effects["direct"]);
        let mut reachable = Observed::default();
        let mut seen = BTreeSet::new();
        let mut stack = vec![root];
        while let Some(function) = stack.pop() {
            if !seen.insert(function) {
                continue;
            }
            let current = scope(function);
            stack.extend(current.calls.values().copied());
            reachable.add(current);
        }
        reachable.check(&effects["reachable"]);
        assert_eq!(
            effects["reachable_function_pcs"],
            serde_json::to_value(&seen).unwrap()
        );
        for category in ["invocations", "wrapped_requests"] {
            for request in effects[category].as_array().unwrap() {
                let mut function = root;
                for edge in request["call_path"].as_array().unwrap() {
                    function = scope(function).calls[&edge["pc"].as_u64().unwrap()];
                    assert_eq!(edge["target_pc"], function);
                }
                assert!(scope(function)
                    .invokes
                    .contains(&request["pc"].as_u64().unwrap()));
            }
        }
    }
    index
}

#[test]
fn native_elfs_match_every_disassembled_instruction() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test_cases/base_sbf_addition_checker/bytecodes");
    for file in ["addition_checker.so", "addition_checker_sbpf_solana.so"] {
        for label in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            analyze(&dir.join(file), temp.path(), label);
            let index = check_disassembly(temp.path());
            assert!(index["instruction_handlers"].as_array().unwrap().is_empty());
            assert!(
                index["entrypoint_effects"]["reachable"]["arithmetic"]
                    .as_u64()
                    .unwrap()
                    > 0
            );
            assert_eq!(index["counts"]["by_mnemonic"]["add64"], 192);
            assert_eq!(index["counts"]["instructions"], 2044);
            assert_eq!(index["counts"]["cpi_calls"], 0);
            assert_eq!(index["counts"]["token_transfers"], 0);
        }
    }
}

#[test]
fn both_commands_return_failure_for_invalid_input() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("empty.so");
    fs::write(&file, []).unwrap();
    for mode in ["reverse", "decompile"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sol-azy"));
        cmd.arg(mode)
            .arg("--bytecodes-file")
            .arg(&file)
            .arg("--out-dir")
            .arg(temp.path());
        if mode == "reverse" {
            cmd.args(["--mode", "disass"]);
        }
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{mode}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("Failed to construct executable"));
    }
    assert!(!temp.path().join("disassembly.out").exists());
    assert!(!temp.path().join("semantic_ir.json").exists());
}

#[test]
#[ignore = "requires cargo-build-sbf and Anchor dependencies"]
fn anchor_handlers_distinguish_requests_to_a_shared_invoke_helper() {
    let temp = tempfile::tempdir().unwrap();
    let out = temp.path();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test_cases/decompiler_anchor_corpus/programs/decompiler_anchor_corpus/Cargo.toml");
    run(Command::new("cargo")
        .arg("build-sbf")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--sbf-out-dir")
        .arg(out));
    analyze(&out.join("decompiler_anchor_corpus.so"), out, false);
    let index = check_disassembly(out);
    let ir = read_json(out, "semantic_ir.json");
    let statements = ir["functions"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| f["blocks"].as_array().unwrap())
        .flat_map(|b| b["statements"].as_array().unwrap())
        .map(|s| (s["pc"].as_u64().unwrap(), s))
        .collect::<BTreeMap<_, _>>();
    let source = fs::read_to_string(manifest.parent().unwrap().join("src/lib.rs")).unwrap();
    let mut framework = BTreeSet::new();
    let mut errors = BTreeSet::new();
    for statement in statements.values() {
        let Some(annotations) = statement["annotations"].as_array() else {
            continue;
        };
        for annotation in annotations {
            let op = &annotation["operation"];
            match op["kind"].as_str().unwrap() {
                "framework_dispatch" => {
                    assert_eq!(statement["operation"]["kind"], "branch");
                    framework.insert(op["name"].as_str().unwrap());
                }
                "anchor_error" if op["source"].is_object() => {
                    let location = &op["source"];
                    assert!(location["file"]
                        .as_str()
                        .unwrap()
                        .ends_with("decompiler_anchor_corpus/src/lib.rs"));
                    let line = location["line"].as_u64().unwrap() as usize;
                    let code = op["code"].as_u64().unwrap();
                    let macro_name = match code {
                        6000 => "require!",
                        6001 => "require_eq!",
                        6002 => "require_keys_eq!",
                        _ => panic!("unexpected custom code {code}"),
                    };
                    assert!(source.lines().nth(line - 1).unwrap().contains(macro_name));
                    errors.insert(code);
                }
                _ => {}
            }
        }
    }
    assert_eq!(
        framework,
        BTreeSet::from(["anchor_event_cpi", "anchor_idl"])
    );
    assert_eq!(errors, BTreeSet::from([6000, 6001, 6002]));
    let handlers = index["instruction_handlers"]
        .as_array()
        .unwrap()
        .iter()
        .inspect(|h| {
            assert_eq!(h["target_kind"], "function");
            assert_eq!(h["basis"], "anchor_hash");
            let target = index["functions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["start_pc"] == h["target_pc"])
                .unwrap();
            assert!(target["handler_branch_pcs"]
                .as_array()
                .unwrap()
                .contains(&h["branch_pc"]));
        })
        .map(|h| (h["target_name"].as_str().unwrap(), &h["effects"]))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        handlers.keys().copied().collect::<Vec<_>>(),
        [
            "close",
            "initialize",
            "initialize_associated_token",
            "move_tokens",
            "read_zero_copy",
            "resize",
            "send_tokens",
            "transfer_from_pda",
            "validate",
        ]
    );
    assert_eq!(index["counts"]["cpi_calls"], 1);
    assert_eq!(index["counts"]["token_transfers"], 2);
    assert_eq!(index["counts"]["system_transfers"], 1);
    for (name, variant) in [
        ("send_tokens", "transfer_checked"),
        ("move_tokens", "transfer"),
    ] {
        let effects = handlers[name];
        assert!(effects["direct"]["arithmetic"].as_u64().unwrap() > 0);
        assert_eq!(effects["reachable"]["token_transfers"], 1);
        let request = &effects["wrapped_requests"][0];
        assert_eq!(request["action"]["kind"], "token_transfer");
        assert_eq!(request["action"]["variant"], variant);
        assert_eq!(
            request["program_id"],
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        );
        assert_eq!(request["pc"], effects["invocations"][0]["pc"]);
        assert!(!request["call_path"].as_array().unwrap().is_empty());
        let accounts = request["action"]["accounts"].as_array().unwrap();
        let expected: &[&str] = if name == "send_tokens" {
            &["source", "mint", "destination", "authority"]
        } else {
            &["source", "destination", "authority"]
        };
        assert_eq!(accounts.len(), expected.len());
        for (index, account) in accounts.iter().enumerate() {
            let role = expected[index];
            assert_eq!(account["index"], index);
            assert_eq!(account["role"], role);
            assert_eq!(
                account["is_writable"],
                matches!(role, "source" | "destination")
            );
            let read_pc = account["pubkey_pointer"]["pc"].as_u64().unwrap();
            assert_eq!(statements[&read_pc]["operation"]["kind"], "load");
        }
    }
    let system = &handlers["transfer_from_pda"]["wrapped_requests"][0];
    assert_eq!(system["action"]["kind"], "system_transfer");
    assert_eq!(system["action"]["accounts"][0]["role"], "source");
    assert_eq!(system["action"]["accounts"][0]["is_signer"], true);
    assert_eq!(system["action"]["accounts"][1]["role"], "destination");
    assert_eq!(system["action"]["accounts"][1]["is_signer"], false);
    assert!(
        system["signed"].is_null(),
        "a signer meta does not establish the seed count"
    );
    assert_eq!(handlers["validate"]["reachable"]["cpi_calls"], 0);
    for (name, effects) in handlers {
        if !matches!(name, "send_tokens" | "move_tokens") {
            assert_eq!(
                effects["reachable"]["token_transfers"], 0,
                "unexpected transfer in {name}"
            );
        }
    }
}

fn check_c_fixture(out: &Path, source: &str, flags: &str) -> (Value, Command) {
    use std::{env, path::PathBuf};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sdk = env::var_os("SBF_SDK_PATH")
        .map(PathBuf::from)
        .or_else(|| {
            env::split_paths(&env::var_os("PATH")?)
                .map(|bin| bin.join("platform-tools-sdk/sbf"))
                .find(|sdk| sdk.join("c/sbf.ld").is_file())
        })
        .expect("set SBF_SDK_PATH to the Solana SDK's sbf directory");
    let llvm = sdk.join("dependencies/platform-tools/llvm/bin");
    let object = out.join("dispatch.o");
    let elf = out.join("dispatch.so");
    run(Command::new(llvm.join("clang"))
        .args(flags.split_whitespace())
        .args(["-target", "sbf", "-fPIC", "-isystem"])
        .arg(sdk.join("c/inc"))
        .arg("-c")
        .arg(root.join("test_cases/decompiler_c_dispatch").join(source))
        .arg("-o")
        .arg(&object));
    run(Command::new(llvm.join("ld.lld"))
        .args(["-z", "notext", "-shared", "--Bdynamic"])
        .arg(sdk.join("c/sbf.ld"))
        .args(["--entry", "entrypoint", "-z", "max-page-size=4096", "-o"])
        .arg(&elf)
        .arg(&object));
    analyze(&elf, out, false);
    let index = check_disassembly(out);
    let mut checker = Command::new("python3");
    checker
        .arg(root.join("scripts/check_decompile.py"))
        .arg(&elf)
        .arg(out)
        .arg("--llvm-objdump")
        .arg(llvm.join("llvm-objdump"));
    run(&mut checker);
    (index, checker)
}

#[test]
#[ignore = "requires Solana's C SDK, platform-tools and Python 3.9+"]
fn c_sdk_dispatch_matches_source_and_llvm() {
    for flags in [
        "-O1",
        "-O2",
        "-O2 -DSEPARATE",
        "-O2 -fno-inline",
        "-O2 -mcpu=v2",
        "-O2 -mcpu=v2 -DSEPARATE",
        "-O2 -mcpu=v2 -fno-inline",
        "-O3",
        "-Os",
        "-Oz",
        "-Oz -DSEPARATE",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let out = temp.path();
        let (index, mut checker) = check_c_fixture(out, "dispatch.c", flags);
        let handlers = index["instruction_handlers"].as_array().unwrap();
        let mut tags = BTreeSet::new();
        for h in handlers {
            let tag = h["discriminator"][0].as_u64().unwrap();
            assert_eq!(h["discriminator"], serde_json::json!([tag]));
            assert!(tags.insert(tag), "duplicate tag {tag} with {flags}");
            let effects = &h["effects"];
            let transfers = u64::from(tag == 1);
            assert_eq!(effects["reachable"]["cpi_calls"], transfers, "{flags}");
            assert_eq!(
                effects["reachable"]["token_transfers"], transfers,
                "{flags}"
            );
            if tag == 1 {
                assert_eq!(h["target_kind"], "inline_block");
                assert!(effects["direct"]["arithmetic"].as_u64().unwrap() >= 2);
                let action = ["invocations", "wrapped_requests"]
                    .into_iter()
                    .flat_map(|k| effects[k].as_array().unwrap())
                    .find(|site| site["action"]["kind"] == "token_transfer")
                    .unwrap();
                assert_eq!(action["syscall"], "sol_invoke_signed_c");
                assert_eq!(action["action"]["variant"], "transfer_checked");
                assert_eq!(action["action"]["decimals"]["value"], 6);
            }
        }
        assert_eq!(tags, BTreeSet::from([0, 1, 6, 177]), "{flags}");
        if flags == "-O2" {
            // A bad branch predicate leaves counts, PCs and edges intact.
            let path = out.join("semantic_ir.json");
            let mut ir = read_json(out, "semantic_ir.json");
            let branch = ir["functions"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .flat_map(|f| f["blocks"].as_array_mut().unwrap())
                .flat_map(|b| b["statements"].as_array_mut().unwrap())
                .find(|s| s["operation"]["kind"] == "branch")
                .unwrap();
            branch["operation"]["condition"]["operator"] = "invalid".into();
            fs::write(path, serde_json::to_vec(&ir).unwrap()).unwrap();
            let result = checker.output().unwrap();
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("predicate"));
        }
    }
}

#[test]
#[ignore = "requires Solana's C SDK, platform-tools and Python 3.9+"]
fn c_sdk_dispatch_without_accounts_matches_source_and_llvm() {
    for flags in ["-O2", "-O2 -mcpu=v1", "-O2 -mcpu=v2", "-Oz -mcpu=v2"] {
        let temp = tempfile::tempdir().unwrap();
        let (index, mut checker) = check_c_fixture(temp.path(), "no_accounts.c", flags);
        let mut tags = BTreeSet::new();
        let multiply = if index["sbpf_version"] == "V2" {
            "lmul64"
        } else {
            "mul64"
        };
        for handler in index["instruction_handlers"].as_array().unwrap() {
            let tag = handler["discriminator"][0].as_u64().unwrap();
            assert_eq!(handler["discriminator"], serde_json::json!([tag]));
            assert!(tags.insert(tag), "duplicate tag {tag} with {flags}");
            assert_eq!(handler["target_kind"], "inline_block");
            let effects = &handler["effects"]["direct"];
            assert_eq!(
                effects["by_syscall"]["sol_set_return_data"]
                    .as_u64()
                    .unwrap_or(0),
                u64::from(tag != 0),
                "{flags} tag {tag}"
            );
            assert_eq!(
                effects["by_mnemonic"][multiply].as_u64().unwrap_or(0),
                u64::from(tag == 2),
                "{flags} tag {tag}"
            );
        }
        assert_eq!(tags, BTreeSet::from([0, 2, 7]), "{flags}");
        if flags == "-O2" {
            // Simulate a shared error in the annotation and both indexes.
            // No instruction, branch, block, action or total has changed.
            fn replace_tag(value: &mut Value) {
                match value {
                    Value::Object(fields) => {
                        if fields.get("discriminator") == Some(&serde_json::json!([2])) {
                            fields.insert("discriminator".into(), serde_json::json!([3]));
                        }
                        fields.values_mut().for_each(replace_tag);
                    }
                    Value::Array(elements) => elements.iter_mut().for_each(replace_tag),
                    _ => {}
                }
            }
            for file in ["semantic_ir.json", "functions.json"] {
                let mut data = read_json(temp.path(), file);
                replace_tag(&mut data);
                fs::write(temp.path().join(file), serde_json::to_vec(&data).unwrap()).unwrap();
            }
            let result = checker.output().unwrap();
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr)
                .contains("discriminator selects another edge"));
        }
    }
}

fn stripped_v3(slots: &[(u8, u8, i16, i32)]) -> Vec<u8> {
    use solana_sbpf::ebpf::MM_BYTECODE_START;
    let len = (slots.len() * 8) as u64;
    // Minimal strict ELF64, one executable PT_LOAD, no section or symbol table.
    let mut elf = vec![0u8; 64 + 56];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (offset, word) in [(16, 3u16), (18, 247), (52, 64), (54, 56), (56, 1)] {
        elf[offset..offset + 2].copy_from_slice(&word.to_le_bytes());
    }
    for (offset, word) in [(20, 1u32), (48, 3), (64, 1), (68, 1)] {
        elf[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    for (offset, word) in [
        (24, MM_BYTECODE_START),
        (32, 64),
        (72, 120),
        (80, MM_BYTECODE_START),
        (88, MM_BYTECODE_START),
        (96, len),
        (104, len),
        (112, 8),
    ] {
        elf[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
    }
    for &(opcode, registers, offset, immediate) in slots {
        elf.extend_from_slice(&[opcode, registers]);
        elf.extend_from_slice(&offset.to_le_bytes());
        elf.extend_from_slice(&immediate.to_le_bytes());
    }
    elf
}

#[test]
fn stripped_v3_uses_slot_pcs_with_or_without_labels() {
    use solana_sbpf::ebpf;
    let elf = stripped_v3(&[
        (ebpf::LD_DW_IMM, 1, 0, 1),
        (0, 0, 0, 0),
        (ebpf::CALL_IMM, 0x10, 0, 1),
        (ebpf::EXIT, 0, 0, 0),
        (ebpf::ADD64_IMM, 1, 0, 42),
        (ebpf::EXIT, 0, 0, 0),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("stripped.so");
    fs::write(&file, &elf).unwrap();
    for labeling in [false, true] {
        let out = tempfile::tempdir().unwrap();
        analyze(&file, out.path(), labeling);
        let index = check_disassembly(out.path());
        assert_eq!(index["counts"]["instructions"], 5);
        assert_eq!(index["counts"]["by_mnemonic"]["add64"], 1);
        assert_eq!(index["counts"]["unresolved_calls"], 0);
        let call = &index["functions"][0]["effects"]["direct_calls"][0];
        assert_eq!(call["pc"], 2);
        assert_eq!(call["target_pc"], 4);
    }
}

#[test]
fn stripped_v3_dispatch_exports_both_inline_and_called_handlers() {
    use solana_sbpf::ebpf;
    let elf = stripped_v3(&[
        (ebpf::LD_DW_REG, 0x23, -8, 0),
        (ebpf::JEQ64_IMM, 3, 8, 0),
        (ebpf::LD_B_REG, 0x26, 0, 0),
        (ebpf::JEQ32_IMM, 6, 2, 0),
        (ebpf::JNE32_IMM, 6, 5, 12),
        (ebpf::JA, 0, 2, 0),
        (ebpf::ADD64_IMM, 0, 0, 1),
        (ebpf::JA, 0, 3, 0),
        (ebpf::CALL_IMM, 0x10, 0, 3),
        (ebpf::JA, 0, 1, 0),
        (ebpf::MOV64_IMM, 0, 0, 1),
        (ebpf::EXIT, 0, 0, 0),
        (ebpf::MUL64_IMM, 0, 0, 3),
        (ebpf::EXIT, 0, 0, 0),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("dispatch.so");
    fs::write(&file, elf).unwrap();
    for labeling in [false, true] {
        let out = tempfile::tempdir().unwrap();
        analyze(&file, out.path(), labeling);
        let index = check_disassembly(out.path());
        let handlers = index["instruction_handlers"].as_array().unwrap();
        assert_eq!(handlers.len(), 2);
        assert_eq!(handlers[0]["discriminator"], serde_json::json!([0]));
        assert_eq!(handlers[0]["target_kind"], "inline_block");
        assert_eq!(handlers[0]["target_pc"], 6);
        assert_eq!(handlers[0]["effects"]["direct"]["by_mnemonic"]["add64"], 1);
        assert_eq!(handlers[1]["discriminator"], serde_json::json!([12]));
        assert_eq!(handlers[1]["target_kind"], "function");
        assert_eq!(handlers[1]["match_block"], 5);
        assert_eq!(handlers[1]["target_pc"], 12);
        assert_eq!(handlers[1]["effects"]["direct"]["by_mnemonic"]["mul64"], 1);
        assert_eq!(
            index["functions"][1]["handler_branch_pcs"],
            serde_json::json!([4])
        );
    }
}

#[test]
#[ignore = "requires cargo-build-sbf, Solana and Borsh dependencies"]
fn borsh_handlers_start_in_the_selected_processor_arm() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test_cases/decompiler_borsh_dispatch/Cargo.toml");
    let temp = tempfile::tempdir().unwrap();
    let out = temp.path();
    for arch in ["v0", "v1", "v2"] {
        for features in [
            "default",
            "unit",
            "separate",
            "separate,unit",
            "no-logs",
            "no-logs,unit",
            "no-logs,separate",
            "no-logs,separate,unit",
        ] {
            run(Command::new("cargo")
                .args(["build-sbf", "--manifest-path"])
                .arg(&manifest)
                .args(["--arch", arch, "--features", features, "--sbf-out-dir"])
                .arg(out));
            analyze(&out.join("decompiler_borsh_dispatch.so"), out, false);
            let index = check_disassembly(out);
            let mut tags = BTreeSet::new();
            for h in index["instruction_handlers"].as_array().unwrap() {
                let tag = h["discriminator"][0].as_u64().unwrap();
                assert_eq!(h["discriminator"], serde_json::json!([tag]));
                assert!(
                    tags.insert(tag),
                    "duplicate tag {tag} with {arch} {features}"
                );
                if !features.contains("no-logs") {
                    assert_eq!(
                        h["target_name"],
                        ["init", "update", "close", "deposit"][tag as usize]
                    );
                }
                let effects = &h["effects"];
                assert_eq!(
                    effects["reachable"]["by_syscall"]["sol_set_return_data"]
                        .as_u64()
                        .unwrap_or(0),
                    u64::from(tag != 0),
                    "wrong return-data action for tag {tag} with {arch} {features}"
                );
                assert_eq!(
                    effects["direct"]["by_mnemonic"][if arch == "v2" { "lmul64" } else { "mul64" }]
                        .as_u64()
                        .unwrap_or(0),
                    u64::from(tag == 1),
                    "wrong multiplication for tag {tag} with {arch} {features}"
                );
                if tag == 3 {
                    assert!(effects["direct"]["by_mnemonic"]["add64"].as_u64().unwrap() >= 1);
                }
            }
            assert_eq!(tags, BTreeSet::from([0, 1, 2, 3]), "{arch} {features}");
        }
    }
}
