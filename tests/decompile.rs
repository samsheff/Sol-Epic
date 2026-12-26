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

impl Observed<'_> {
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
    let mut observed = BTreeMap::new();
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
            function["instruction_handlers"],
            summary["instruction_handlers"]
        );
        assert_eq!(function["start_pc"], pc);
        let current = observed.entry(pc).or_insert_with(Observed::default);
        let mut count = 0;
        for block in function["blocks"].as_array().unwrap() {
            assert_eq!(block["start_pc"], pc);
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
                for histogram in [&mut program, &mut *current] {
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
                    }
                    "callx" => {
                        assert_eq!(op["kind"], "call");
                        assert_eq!(assembly, format!("callx r{}", op["target"]["register"]));
                        assert!(op["target_value"].is_object());
                        current.unresolved.push(pc);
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
    for handler in functions
        .iter()
        .flat_map(|f| f["instruction_handlers"].as_array().unwrap())
    {
        let root = handler["target_pc"].as_u64().unwrap();
        let effects = &handler["effects"];
        observed[&root].check(&effects["direct"]);
        let mut reachable = Observed::default();
        let mut seen = BTreeSet::new();
        let mut stack = vec![root];
        while let Some(function) = stack.pop() {
            if !seen.insert(function) {
                continue;
            }
            let current = &observed[&function];
            stack.extend(current.calls.values().copied());
            reachable.invokes.extend(&current.invokes);
            for (op, n) in &current.mnemonics {
                *reachable.mnemonics.entry(op).or_default() += n;
            }
            for (name, n) in &current.syscalls {
                *reachable.syscalls.entry(name).or_default() += n;
            }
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
                    function = observed[&function].calls[&edge["pc"].as_u64().unwrap()];
                    assert_eq!(edge["target_pc"], function);
                }
                assert!(observed[&function]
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
    for (file, label) in [
        ("addition_checker.so", true),
        ("addition_checker_sbpf_solana.so", false),
    ] {
        let temp = tempfile::tempdir().unwrap();
        analyze(&dir.join(file), temp.path(), label);
        let index = check_disassembly(temp.path());
        assert_eq!(index["counts"]["by_mnemonic"]["add64"], 192);
        assert_eq!(index["counts"]["instructions"], 2044);
        assert_eq!(index["counts"]["cpi_calls"], 0);
        assert_eq!(index["counts"]["token_transfers"], 0);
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
    let handlers = index["functions"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| f["instruction_handlers"].as_array().unwrap())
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

#[test]
fn stripped_v3_uses_slot_pcs_with_or_without_labels() {
    use solana_sbpf::ebpf::{self, MM_BYTECODE_START};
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
        (96, 48),
        (104, 48),
        (112, 8),
    ] {
        elf[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
    }
    for (opcode, registers, imm) in [
        (ebpf::LD_DW_IMM, 1, 1i32),
        (0, 0, 0),
        (ebpf::CALL_IMM, 0x10, 1),
        (ebpf::EXIT, 0, 0),
        (ebpf::ADD64_IMM, 1, 42),
        (ebpf::EXIT, 0, 0),
    ] {
        elf.extend_from_slice(&[opcode, registers, 0, 0]);
        elf.extend_from_slice(&imm.to_le_bytes());
    }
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
