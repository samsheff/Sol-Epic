mod dispatch;
mod pseudocode;

use super::semantic::build_semantic_ir;
use super::*;
use solana_sbpf::{elf::Executable, verifier::RequisiteVerifier};
use test_utils::{create_vm, TestContextObject};

#[test]
fn decompiles_native_fixture_end_to_end() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test_cases/base_sbf_addition_checker/bytecodes/addition_checker.so");
    let dir = tempfile::tempdir().unwrap();
    let out_dir = dir.path();

    let stats = decompile_program(&fixture, out_dir, true).unwrap();
    assert_eq!(stats.unknown_operations, 0);
    assert_eq!(stats.instruction_handlers, 0);
    assert!(stats.functions > 1);
    for output in [
        OutputFile::Decompiled,
        OutputFile::Program,
        OutputFile::Pseudocode,
        OutputFile::CallGraph,
        OutputFile::SemanticIr,
        OutputFile::LowIr,
        OutputFile::Functions,
    ] {
        assert!(out_dir.join(output.default_filename()).is_file());
    }
    let pseudocode = fs::read_to_string(out_dir.join("decompiled.txt")).unwrap();
    assert!(pseudocode.contains("No instruction discriminator identified"));
    assert!(pseudocode.contains("parse_program_input(program_input)"));
    assert!(pseudocode.contains("instruction_data.length"));
    assert!(pseudocode.contains("1337"));
    assert!(pseudocode.contains("You win!"));
    let semantic: SemanticProgram =
        serde_json::from_reader(File::open(out_dir.join("semantic_ir.json")).unwrap()).unwrap();
    assert_eq!(
        semantic.schema_version,
        semantic::SEMANTIC_IR_SCHEMA_VERSION
    );
    assert_eq!(semantic.unknown_operations, 0);
}

use super::{
    cpi::{CpiAction, TokenTransferKind},
    low_ir::{BinaryOperator, Expression, LowOperation, LowProgram, Register},
    semantic::{ArithmeticOperator, SemanticExpression, SemanticOperation, SemanticStatement},
};
use solana_address::Address as Pubkey;
use solana_sbpf::{
    assembler::assemble,
    program::{BuiltinProgram, SBPFVersion},
    vm::Config,
};
use std::sync::Arc;

fn executable(source: &str, version: SBPFVersion) -> Executable<TestContextObject> {
    let mut loader = BuiltinProgram::new_loader(Config {
        enabled_sbpf_versions: version..=version,
        enable_symbol_and_section_labels: true,
        ..Config::default()
    });
    crate::reverse::syscalls::register_solana_syscalls(&mut loader).unwrap();
    assemble(source, Arc::new(loader)).unwrap()
}

pub(super) fn lift(source: &str, version: SBPFVersion) -> (LowProgram, SemanticProgram) {
    let executable = executable(source, version);
    let analysis = analyze_executable(&executable).unwrap();
    let mut low = build_low_ir(&executable, &analysis);
    normalize_program(&mut low);
    let semantic = build_semantic_ir(
        &low,
        executable.get_ro_section(),
        executable.get_ro_region().vm_addr,
    );
    validation::validate_coverage(&analysis, &low, &semantic).unwrap();
    (low, semantic)
}

fn statements(program: &SemanticProgram) -> impl Iterator<Item = &SemanticStatement> {
    program
        .functions
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|block| &block.statements)
}

#[test]
fn arithmetic_survives_folding_spills_casts_and_dead_values() {
    let (low, program) = lift(
        "
        mov64 r1, 7
        add64 r1, 2
        stxdw [r10-8], r1
        ldxdw r2, [r10-8]
        mul64 r2, 3
        mov64 r2, r10
        add64 r2, -16
        lsh64 r3, 32
        rsh64 r3, 32
        neg32 r4
        mov64 r0, 0
        exit",
        SBPFVersion::V0,
    );
    let ops = statements(&program)
        .map(|s| &s.operation)
        .collect::<Vec<_>>();
    assert_eq!(ops.len(), 12);
    assert_eq!(program.counts.arithmetic, 6);
    assert_eq!(program.counts.by_mnemonic["add64"], 2);
    assert!(matches!(ops[1], SemanticOperation::Arithmetic {
        operator: ArithmeticOperator::Binary(BinaryOperator::Add), width: 64,
        result: SemanticExpression::Constant { value: 9, .. }, operands, ..
    } if operands == &[Expression::register(1), Expression::constant(2, Some(2), 64)]));
    assert!(matches!(
        ops[2],
        SemanticOperation::Store {
            address: SemanticExpression::Stack { offset: -8 },
            ..
        }
    ));
    assert!(matches!(
        ops[3],
        SemanticOperation::Load {
            value: SemanticExpression::Constant { value: 9, .. },
            ..
        }
    ));
    assert!(matches!(
        ops[4],
        SemanticOperation::Arithmetic {
            result: SemanticExpression::Constant { value: 27, .. },
            ..
        }
    ));
    assert!(matches!(
        ops[6],
        SemanticOperation::Arithmetic {
            result: SemanticExpression::Stack { offset: -16 },
            ..
        }
    ));
    assert!(matches!(
        ops[8],
        SemanticOperation::Arithmetic {
            result: SemanticExpression::Cast { width: 32, .. },
            ..
        }
    ));
    assert_eq!(
        low.functions[0].blocks[0].instructions[3].opcode,
        solana_sbpf::ebpf::LD_DW_REG
    );
}

const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

fn invoke_source(abi: &str, program: &str, data: &str, len: usize, extra: &str) -> String {
    let key = program.parse::<Pubkey>().unwrap().to_bytes();
    let mut source = String::new();
    for (i, bytes) in key.as_chunks::<8>().0.iter().enumerate() {
        let word = u64::from_le_bytes(*bytes);
        source.push_str(&format!(
            "lddw r6, 0x{word:016x}\nstxdw [r10-{}], r6\n",
            32 - 8 * i
        ));
    }
    let layout = if abi == "c" {
        "mov64 r7, r10\nadd64 r7, -32\nstxdw [r10-80], r7"
    } else {
        "stdw [r10-80], 0\nstdw [r10-72], 4"
    };
    format!(
        "{source}
        {layout}
        stdw [r10-64], 4
        mov64 r7, r10
        add64 r7, -112
        stxdw [r10-56], r7
        stdw [r10-48], {len}
        stdw [r10-40], {len}
        {data}
        {extra}
        mov64 r1, r10
        add64 r1, -80
        syscall sol_invoke_signed_{abi}
        exit"
    )
}

#[test]
fn decodes_c_and_rust_transfer_instructions_and_signer_counts() {
    for (abi, program, tag, length, count, expected) in [
        ("c", TOKEN, 3, 9, 0, TokenTransferKind::Transfer),
        (
            "rust",
            TOKEN_2022,
            12,
            10,
            2,
            TokenTransferKind::TransferChecked,
        ),
    ] {
        let data = format!("stb [r10-112], {tag}\nstdw [r10-111], 125\nstb [r10-103], 6");
        let source = invoke_source(abi, program, &data, length, &format!("mov64 r5, {count}"));
        let (_, ir) = lift(&source, SBPFVersion::V0);
        let site = statements(&ir)
            .find(|s| matches!(s.operation, SemanticOperation::Invoke { .. }))
            .unwrap();
        let SemanticOperation::Invoke {
            signed,
            signer_seed_count,
            signer_seeds,
            decoded: Some(ix),
            ..
        } = &site.operation
        else {
            panic!("{site:?}")
        };
        assert_eq!(*signed, Some(count != 0));
        assert_eq!(signer_seeds.is_some(), count != 0);
        assert!(
            matches!(signer_seed_count, SemanticExpression::Constant { value, .. } if *value == count)
        );
        assert_eq!(ix.program_id.as_deref(), Some(program));
        assert!(!ix.evidence.is_empty());
        let Some(CpiAction::TokenTransfer {
            variant,
            amount,
            decimals,
            ..
        }) = &ix.action
        else {
            panic!("{ix:?}")
        };
        assert_eq!(*variant, expected);
        assert!(matches!(
            amount,
            Some(SemanticExpression::Constant { value: 125, .. })
        ));
        assert_eq!(decimals.is_some(), tag == 12);
        assert_eq!(ir.counts.token_transfers, 1);
        assert!(render_pseudocode(&ir).contains("token.transfer"));
    }
}

#[test]
fn ambiguous_or_incompatible_payloads_stay_generic_invocations() {
    for (program, len, extra) in [
        ("11111111111111111111111111111111", 9, ""),
        (TOKEN, 8, ""),
        (TOKEN, 9, "stb [r10-112], 4"),
        (TOKEN, 9, "stb [r10-1], 0"),
        (TOKEN, 9, "stdw [r10-64], 2"),
        (TOKEN, 9, "jne r8, 0, join\nstb [r10-112], 4\njoin:"),
        (TOKEN, 9, "callx r8"),
    ] {
        let source = invoke_source(
            "c",
            program,
            "stb [r10-112], 3\nstdw [r10-111], 5",
            len,
            extra,
        );
        let (_, ir) = lift(&source, SBPFVersion::V0);
        assert_eq!(ir.counts.cpi_calls, 1);
        assert_eq!(ir.counts.token_transfers, 0, "{source}");
        assert!(statements(&ir)
            .any(|s| matches!(s.operation, SemanticOperation::Invoke { signed: None, .. })));
    }
}

#[test]
fn decodes_fee_transfer_with_dynamic_amount_and_separates_system_transfer() {
    let fee = invoke_source(
        "rust",
        TOKEN_2022,
        "sth [r10-112], 282\nstxdw [r10-110], r3\nstb [r10-102], 9\nstdw [r10-101], 7",
        19,
        "",
    );
    let (_, ir) = lift(&fee, SBPFVersion::V0);
    let site = &ir.functions[0].effects.invocations[0];
    assert_eq!(site.signed, None);
    assert!(matches!(
        site.action,
        Some(CpiAction::TokenTransfer {
            variant: TokenTransferKind::TransferCheckedWithFee,
            amount: Some(SemanticExpression::Register {
                register: Register(3)
            }),
            fee: Some(SemanticExpression::Constant { value: 7, .. }),
            ..
        })
    ));
    let source = invoke_source(
        "c",
        "11111111111111111111111111111111",
        "stw [r10-112], 2\nstdw [r10-108], 555",
        12,
        "",
    );
    let (_, ir) = lift(&source, SBPFVersion::V0);
    assert_eq!(ir.counts.token_transfers, 0);
    assert!(matches!(
        ir.functions[0].effects.invocations[0].action,
        Some(CpiAction::SystemTransfer {
            lamports: Some(SemanticExpression::Constant { value: 555, .. }),
            ..
        })
    ));
}

#[test]
fn named_dispatch_keeps_unnamed_siblings_and_separates_framework_branches() {
    use semantic::AnnotationKind;
    let (low, _) = lift(
        "
        ldxdw r6, [r1+0]
        ldxdw r6, [r6+0]
        lddw r7, 0xed9b980d1f6dafaf
        jeq r6, r7, named
        lddw r7, 0x123456789abcdef0
        jeq r6, r7, stripped
        lddw r7, 0x0a69e9a778bcf440
        jeq r6, r7, builtin
        lddw r7, 0x1d9acb512ea545e4
        jeq r6, r7, builtin
        ldxdw r6, [r1+8]
        ldxdw r6, [r6+0]
        jeq r6, 91, unrelated
        exit
        named:
        call function_named
        exit
        stripped:
        call function_hidden
        exit
        builtin:
        call function_error
        exit
        unrelated:
        call function_error
        exit
        function_named:
        exit
        function_hidden:
        exit
        function_error:
        exit",
        SBPFVersion::V0,
    );
    let ir = build_semantic_ir(&low, b"Instruction: Initialize\0", 0x1000);
    let handlers = &ir.functions[0].instruction_handlers;
    assert_eq!(handlers.len(), 2);
    assert_eq!(handlers, &ir.instruction_handlers);
    assert_eq!(handlers[0].basis, semantic::DispatchBasis::AnchorHash);
    assert_eq!(handlers[1].basis, semantic::DispatchBasis::AnchorSibling);
    assert_eq!(handlers[0].target_name, "initialize");
    assert_eq!(handlers[1].target_name, "function_hidden");
    let framework: Vec<_> = statements(&ir).flat_map(|s| s.annotations.iter().filter_map(|a| {
        if let AnnotationKind::FrameworkDispatch { name, match_block, .. } = &a.operation {
            assert!(matches!(s.operation, SemanticOperation::Branch { taken, .. } if taken == *match_block));
            Some(name.as_str())
        } else { None }
    })).collect();
    assert_eq!(framework, ["anchor_idl", "anchor_event_cpi"]);
}

#[test]
fn handler_counts_include_shared_helper_once_and_keep_direct_effects_separate() {
    let source = format!(
        "entrypoint:
        ldxdw r6, [r1+0]
        ldxdw r6, [r6+0]
        lddw r7, 0x123456789abcdef0
        jeq r6, r7, first
        lddw r7, 0x1020304050607080
        jeq r6, r7, second
        exit
        first:
        call function_handler
        exit
        second:
        call function_other
        exit
        function_handler:
        {}
        call function_helper
        call function_helper
        exit
        function_other:
        mov64 r0, 0
        exit
        function_helper:
        call function_handler
        {}",
        "add64 r2, 1\n".repeat(128),
        invoke_source(
            "c",
            TOKEN,
            "stb [r10-112], 3\nstdw [r10-111], 500",
            9,
            "mov64 r5, 0"
        )
    );
    let (low, ir) = lift(&source, SBPFVersion::V0);
    let idx = ir.function_index();
    let handlers = &idx.functions[0].instruction_handlers;
    assert_eq!(handlers.len(), 2);
    let first = handlers[0].effects.as_ref().unwrap();
    assert_eq!(first.direct.by_mnemonic["add64"], 128);
    assert_eq!(first.direct.cpi_calls, 0);
    assert_eq!(first.reachable_function_count, 2);
    assert_eq!(first.reachable.cpi_calls, 1);
    assert_eq!(first.reachable.token_transfers, 1);
    assert_eq!(first.invocations[0].call_path.len(), 1);
    assert_eq!(handlers[1].effects.as_ref().unwrap().reachable.cpi_calls, 0);
    assert!(statements(&ir)
        .any(|s| matches!(s.operation, SemanticOperation::Branch { .. })
            && !s.annotations.is_empty()));
    let encoded = serde_json::to_vec(&ir).unwrap();
    assert_eq!(
        serde_json::from_slice::<SemanticProgram>(&encoded).unwrap(),
        ir
    );
    let program = executable(&source, SBPFVersion::V0);
    let analysis = analyze_executable(&program).unwrap();
    for index in 0..9 {
        let mut corrupt = ir.clone();
        let effects = corrupt.functions[0].instruction_handlers[0]
            .effects
            .as_mut()
            .unwrap();
        match index {
            0 => effects.direct.arithmetic = 0,
            1 => *effects.reachable.by_mnemonic.get_mut("add64").unwrap() = 0,
            // The next instruction is another valid call to the same helper.
            2 => effects.invocations[0].call_path[0].pc += 2,
            3 => corrupt.functions[0].effects.direct_calls.clear(),
            4 => effects.invocations[0].signed = Some(true),
            5 => effects.invocations[0].action = None,
            6 => corrupt.functions[0].instruction_handlers[0]
                .target_name
                .clear(),
            7 => corrupt.functions.last_mut().unwrap().effects.invocations[0].pc += 1,
            _ => corrupt.functions[0]
                .blocks
                .iter_mut()
                .flat_map(|b| &mut b.statements)
                .flat_map(|s| &mut s.annotations)
                .next()
                .unwrap()
                .evidence
                .clear(),
        }
        assert!(
            validation::validate_coverage(&analysis, &low, &corrupt).is_err(),
            "accepted corrupt handler summary {index}"
        );
    }
}

/// Use the interpreter as an independent oracle for promotion, overflow,
/// operand order, and signed division. Only execute these short local tests.
#[test]
fn constant_results_match_the_pinned_interpreter() {
    use SBPFVersion::*;
    let common = [
        "mov64 r0, -1\nadd64 r0, 1",
        "mov32 r0, -1\nmov32 r0, r0",
        "mov64 r0, 2147483647\nadd32 r0, 1",
        "mov64 r0, 4\nsub32 r0, 11",
        "mov64 r0, 4\nsub64 r0, 11",
        "mov64 r0, -19\nmov64 r2, 3\nsub32 r0, r2",
        "mov64 r0, -4\narsh32 r0, 1",
        "mov64 r0, -4\narsh64 r0, 1",
        "mov64 r0, -1\nmov64 r2, 65\nrsh64 r0, r2",
        "mov64 r0, 16909060\nbe16 r0",
        "mov64 r0, -4\nbe32 r0",
        "mov64 r0, -4\nbe64 r0",
        "mov64 r0, -1\nstxw [r10-8], r0\nldxw r0, [r10-8]",
        "stb [r10-8], -1\nldxb r0, [r10-8]",
        "sth [r10-8], -1\nldxh r0, [r10-8]",
        "stw [r10-8], -1\nldxw r0, [r10-8]",
        "stdw [r10-8], -1\nldxdw r0, [r10-8]",
    ];
    let legacy = [
        "mov64 r0, -2\nmul32 r0, 3",
        "mov64 r0, 1\nneg32 r0",
        "mov64 r0, -99\nneg64 r0",
        "mov64 r0, -1\ndiv64 r0, -1",
        "mov64 r0, -1\nmod32 r0, 15",
        "lddw r0, 0x1122334455667788\nle16 r0",
        "lddw r0, 0x1122334455667788\nle32 r0",
        "lddw r0, 0x1122334455667788\nle64 r0",
    ];
    let pqr = [
        "mov64 r0, -7\nsdiv32 r0, 2",
        "mov64 r0, -7\nsrem32 r0, 2",
        "mov64 r0, -7\nsdiv64 r0, 2",
        "mov64 r0, -7\nsrem64 r0, 2",
        "mov64 r0, -1\nuhmul64 r0, -1",
        "mov64 r0, -1\nshmul64 r0, 2",
        "mov64 r0, -1\nmov64 r2, -2\nuhmul64 r0, r2",
        "mov64 r0, -1\nmov64 r2, -2\nshmul64 r0, r2",
        "mov64 r0, -1\nudiv64 r0, -2",
        "mov64 r0, -1\nurem64 r0, -2",
        "mov64 r0, -1\nlmul32 r0, -2",
        "mov64 r0, -1\nlmul64 r0, -2",
        "mov64 r0, 7\nhor64 r0, 2",
    ];
    for version in [V0, V1, V2, V3, V4] {
        let extra = if version.enable_pqr() {
            &pqr[..]
        } else {
            &legacy[..]
        };
        let mut operators = vec!["add", "sub", "and", "or", "xor", "lsh", "rsh", "arsh"];
        if version.enable_pqr() {
            operators.extend(["lmul", "udiv", "urem", "sdiv", "srem"]);
        } else {
            operators.extend(["mul", "div", "mod"]);
        }
        let mut cases = common
            .iter()
            .chain(extra)
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        for op in operators {
            for width in [32, 64] {
                for operand in ["7", "r2"] {
                    cases.push(format!(
                        "mov64 r0, -123456789\nmov64 r2, -19\n{op}{width} r0, {operand}"
                    ));
                }
            }
        }
        for instructions in cases {
            let source = format!("{instructions}\nexit");
            let program = executable(&source, version);
            program
                .verify::<RequisiteVerifier>()
                .unwrap_or_else(|e| panic!("{version:?} {source}: {e}"));
            let mut context = TestContextObject::new(100);
            create_vm!(vm, &program, &mut context, stack, heap, vec![], None);
            let (_, result) = vm.execute_program(&program, true);
            let expected = result.unwrap();
            let (_, ir) = lift(&source, version);
            let pseudocode = render_pseudocode(&ir);
            for stmt in statements(&ir)
                .filter(|s| matches!(s.operation, SemanticOperation::Arithmetic { .. }))
            {
                let mnemonic = stmt.assembly.split_whitespace().next().unwrap();
                assert!(
                    pseudocode.contains(&format!(" = {mnemonic}(")),
                    "{source}\n{pseudocode}"
                );
            }
            let observed = &statements(&ir).last().unwrap().operation;
            assert!(
                matches!(observed, SemanticOperation::Return {
                value: SemanticExpression::Constant { value, .. }
            } if *value == expected),
                "{version:?} {source}: {observed:?} != {expected}"
            );
        }
    }
}

#[test]
fn relative_calls_use_slot_pcs_and_versioned_callx_registers() {
    use super::low_ir::CallTarget;
    for version in [SBPFVersion::V0, SBPFVersion::V2, SBPFVersion::V3] {
        let (_, ir) = lift("callx r8\nexit", version);
        assert!(matches!(
            statements(&ir).next().unwrap().operation,
            SemanticOperation::Call {
                target: CallTarget::Indirect {
                    register: Register(8)
                },
                ..
            }
        ));
        assert_eq!(ir.counts.unresolved_calls, 1);
    }
    let (_, ir) = lift(
        "
        lddw r1, 0x123456789abcdef0
        call function_dest
        jeq32 r0, 13, done
        mov64 r0, 1
        done:
        exit
        function_dest:
        mov64 r0, 13
        exit",
        SBPFVersion::V3,
    );
    let ops = statements(&ir).collect::<Vec<_>>();
    assert_eq!(ops[0].evidence[0].end - ops[0].evidence[0].start, 16);
    assert_eq!(ops[1].pc, 2);
    assert_eq!(ops[1].assembly, "call function_dest");
    assert!(matches!(
        ops[1].operation,
        SemanticOperation::Call {
            target: CallTarget::Function { pc: 6, .. },
            ..
        }
    ));
    assert!(matches!(&ops[2].operation, SemanticOperation::Branch {
        condition, taken: 5, fallthrough: 4
    } if condition.width == 32));
    assert_eq!(ir.counts.arithmetic, 0);
}

#[test]
fn indirect_targets_keep_the_value_read_before_the_call() {
    for register in [2, 8] {
        let source = format!("ldxdw r{register}, [r1+8]\ncallx r{register}\nexit");
        let (_, ir) = lift(&source, SBPFVersion::V3);
        let call = &statements(&ir).nth(1).unwrap().operation;
        assert!(
            matches!(call, SemanticOperation::Call { target_value: Some(value), .. }
            if matches!(value.as_ref(), SemanticExpression::Load { pc: 0, .. }))
        );
        assert!(render_pseudocode(&ir).contains("# target = read_0"));
        assert_eq!(ir.functions[0].effects.unresolved_call_pcs, [1]);
        assert!(ir.functions[0].effects.direct_calls.is_empty());
    }
}

#[test]
fn loops_back_to_function_entry_merge_the_original_inputs() {
    let (_, ir) = lift(
        "entrypoint:\nadd64 r2, 1\njlt r2, 3, entrypoint\nexit",
        SBPFVersion::V0,
    );
    let phi = &ir.functions[0].blocks[0].phis[0];
    assert_eq!(phi.register, Register(2));
    assert_eq!(phi.sources[0].block, None);
    assert_eq!(phi.sources[1].block, Some(0));
    assert!(matches!(
        phi.sources[0].value,
        SemanticExpression::Register {
            register: Register(2)
        }
    ));
    assert!(matches!(
        phi.sources[1].value,
        SemanticExpression::Binary { .. }
    ));
}

#[test]
fn fallthrough_to_a_loop_header_stays_in_the_same_function() {
    let (_, ir) = lift(
        "mov64 r0, 0\nloop:\nadd64 r0, 1\njlt r0, 3, loop\nexit",
        SBPFVersion::V0,
    );
    assert_eq!(ir.functions.len(), 1);
    let blocks = &ir.functions[0].blocks;
    assert_eq!(blocks[0].successors, [1]);
    assert_eq!(blocks[1].predecessors.len(), 2);
    assert_eq!(blocks[1].phis[0].register, Register(0));
    assert_eq!(blocks[1].phis[0].sources.len(), 2);
    assert_eq!(ir.functions[0].effects.counts.arithmetic, 1);
}

#[test]
fn propagated_reads_keep_their_pc_across_writes_to_the_same_address() {
    let (_, ir) = lift(
        "ldxdw r0, [r1+0]\nadd64 r0, 1\nstxdw [r1+0], r0\nexit",
        SBPFVersion::V3,
    );
    let value = &statements(&ir).last().unwrap().operation;
    assert!(matches!(value, SemanticOperation::Return {
        value: SemanticExpression::Binary { left, .. }
    } if matches!(left.as_ref(), SemanticExpression::Load { pc: 0, .. })));
    assert!(render_pseudocode(&ir).contains("return add64(read_0, 1)"));
}

#[test]
fn possible_aliases_invalidate_spill_values_before_reloads_and_invocations() {
    for change in [
        "mov64 r7, r10\nadd64 r7, r6\nstb [r7+0], 0",
        "jeq r2, 0, join\nmov64 r1, r10\njoin:\nstw [r1-8], 9",
        "callx r9",
        "syscall 123456",
        ".fill 1, 0xff",
    ] {
        let source = format!(
            "stdw [r10-8], 1\n{change}\nldxdw r5, [r10-8]\nsyscall sol_invoke_signed_c\nexit"
        );
        let (_, ir) = lift(&source, SBPFVersion::V0);
        assert!(
            statements(&ir).any(|s| matches!(
                s.operation,
                SemanticOperation::Load {
                    destination: Register(5),
                    value: SemanticExpression::Load { .. },
                    ..
                }
            )),
            "{source}"
        );
        assert_eq!(
            ir.functions[0].effects.invocations[0].signed, None,
            "{source}"
        );
    }
}

#[test]
fn expression_growth_is_bounded_and_overlapping_spills_are_invalidated() {
    let source = format!(
        "stdw [r10-8], 17\nstb [r10-7], 1\nldxdw r0, [r10-8]\n{}exit",
        "add64 r0, r0\n".repeat(256)
    );
    let (low, ir) = lift(&source, SBPFVersion::V0);
    assert!(matches!(
        low.functions[0].blocks[0].instructions[2].operation,
        LowOperation::Load { .. }
    ));
    assert_eq!(ir.counts.arithmetic, 256);
    let json = serde_json::to_string(&ir).unwrap();
    assert!(json.contains("\"kind\":\"definition\""));
    assert_eq!(serde_json::from_str::<SemanticProgram>(&json).unwrap(), ir);
}

#[test]
fn return_data_syscalls_preserve_lengths_outputs_and_return_values() {
    let (_, ir) = lift(
        "
        mov64 r2, 11
        syscall sol_set_return_data
        mov64 r1, r10
        add64 r1, -64
        mov64 r2, 32
        mov64 r3, r10
        add64 r3, -32
        syscall sol_get_return_data
        exit",
        SBPFVersion::V3,
    );
    let ops: Vec<_> = statements(&ir).map(|s| &s.operation).collect();
    assert!(matches!(
        ops[1],
        SemanticOperation::SetReturnData {
            data: SemanticExpression::ProgramInput,
            length: SemanticExpression::Constant { value: 11, .. },
        }
    ));
    assert!(matches!(
        ops[7],
        SemanticOperation::GetReturnData {
            destination: SemanticExpression::Stack { offset: -64 },
            capacity: SemanticExpression::Constant { value: 32, .. },
            program_id_destination: SemanticExpression::Stack { offset: -32 },
        }
    ));
    assert!(matches!(
        ops[8],
        SemanticOperation::Return {
            value: SemanticExpression::CallResult { pc: 7, .. }
        }
    ));
    assert_eq!(ir.counts.by_syscall["sol_get_return_data"], 1);
    assert_eq!(ir.counts.by_syscall["sol_set_return_data"], 1);
    assert!(render_pseudocode(&ir).contains("return call_result_7"));
}

#[test]
fn abort_and_panic_have_no_result_or_fallthrough() {
    for version in [SBPFVersion::V0, SBPFVersion::V2, SBPFVersion::V3] {
        for (name, arity) in [("abort", 0), ("sol_panic_", 4)] {
            let source = format!("mov64 r0, 17\njeq r1, 1, done\nsyscall {name}\ndone:\nexit");
            let (low, ir) = lift(&source, version);
            let terminal = &low.functions[0].blocks[1];
            assert!(terminal.successors.is_empty());
            assert!(terminal.instructions[0].writes.is_empty());
            assert!(matches!(
                &terminal.instructions[0].operation,
                LowOperation::Syscall { result: None, .. }
            ));
            let ops = statements(&ir).collect::<Vec<_>>();
            assert!(
                matches!(&ops[2].operation, SemanticOperation::Terminate { name: actual, arguments }
                if actual == name && arguments.len() == arity)
            );
            assert!(matches!(
                &ops[3].operation,
                SemanticOperation::Return {
                    value: SemanticExpression::Constant { value: 17, .. }
                }
            ));
            assert_eq!(ir.functions[0].blocks[2].predecessors, [0]);
            assert!(ir.functions[0].blocks[2].phis.is_empty());
            assert_eq!(ir.counts.by_syscall[name], 1);
            let text = render_pseudocode(&ir);
            assert!(text.contains("terminates execution") && !text.contains("call_result_2"));
        }
    }
    let (_, ir) = lift("syscall abort\nadd64 r0, 1\nexit", SBPFVersion::V0);
    assert_eq!(ir.counts.instructions, 3);
    assert_eq!(ir.counts.arithmetic, 1);
    assert_eq!(ir.functions[0].effects.counts.arithmetic, 0);
    assert_eq!(ir.functions[1].start_pc, 1);
}

#[test]
fn preserves_syscall_signatures_and_unresolved_hashes() {
    let (_, ir) = lift(
        "
        syscall sol_get_stack_height
        syscall sol_get_epoch_stake
        syscall sol_log_compute_units_
        syscall sol_get_sysvar
        syscall sol_try_find_program_address
        syscall sol_memcmp_
        syscall sol_sha256
        syscall 123456
        exit",
        SBPFVersion::V3,
    );
    let calls = statements(&ir).collect::<Vec<_>>();
    assert_eq!(ir.counts.syscalls, 8);
    assert_eq!(ir.counts.unknown_syscalls, 1);
    assert_eq!(ir.counts.cpi_calls, 0);
    assert!(
        matches!(&calls[0].operation, SemanticOperation::Syscall { arguments, .. } if arguments.is_empty())
    );
    assert!(
        matches!(&calls[1].operation, SemanticOperation::Syscall { arguments, .. } if arguments.len() == 1)
    );
    assert!(
        matches!(&calls[2].operation, SemanticOperation::Log { arguments, .. } if arguments.is_empty())
    );
    assert!(
        matches!(&calls[3].operation, SemanticOperation::ReadSysvar { destination, arguments, .. }
        if arguments.len() == 4 && destination == &arguments[1])
    );
    assert!(matches!(
        &calls[4].operation,
        SemanticOperation::DeriveProgramAddress {
            find_bump: true,
            bump_destination: Some(_),
            ..
        }
    ));
    assert!(
        matches!(&calls[5].operation, SemanticOperation::MemoryOperation { arguments, .. } if arguments.len() == 4)
    );
    assert!(
        matches!(&calls[6].operation, SemanticOperation::Hash { arguments, .. } if arguments.len() == 3)
    );
    assert!(
        matches!(&calls[7].operation, SemanticOperation::Syscall { arguments, .. } if arguments.len() == 5)
    );
    assert_eq!(calls[7].syscall_hash, Some(123456));
}

#[test]
fn coverage_preserves_syscall_kinds_and_call_abi_registers() {
    let source = "syscall sol_memcmp_\nsyscall sol_get_sysvar\ncallx r8\nexit";
    let binary = executable(source, SBPFVersion::V0);
    let analysis = analyze_executable(&binary).unwrap();
    let (low, ir) = lift(source, SBPFVersion::V0);
    for case in 0..5 {
        let mut low = low.clone();
        let mut ir = ir.clone();
        let raw = &mut low.functions[0].blocks[0].instructions;
        let stmts = &mut ir.functions[0].blocks[0].statements;
        match case {
            0 => {
                let SemanticOperation::MemoryOperation { name, arguments } =
                    stmts[0].operation.clone()
                else {
                    panic!()
                };
                stmts[0].operation = SemanticOperation::Syscall { name, arguments };
            }
            1 => {
                let SemanticOperation::ReadSysvar {
                    destination,
                    arguments,
                    ..
                } = &mut stmts[1].operation
                else {
                    panic!()
                };
                *destination = arguments[0].clone();
            }
            2 => {
                let LowOperation::Syscall { arguments, .. } = &mut raw[1].raw_operation else {
                    panic!()
                };
                arguments.swap(0, 1);
            }
            _ => {
                let LowOperation::Call {
                    result,
                    target_value,
                    ..
                } = &mut raw[2].raw_operation
                else {
                    panic!()
                };
                if case == 3 {
                    *result = Register(1);
                } else {
                    *target_value = Some(Box::new(Expression::register(7)));
                }
            }
        }
        assert!(
            validation::validate_coverage(&analysis, &low, &ir).is_err(),
            "case {case}"
        );
    }
}

#[test]
fn validation_rejects_missing_misclassified_and_misattributed_instructions() {
    let source = "lddw r0, 0x123456789abcdef0\nadd64 r0, 1\nexit";
    let program = executable(source, SBPFVersion::V0);
    let analysis = analyze_executable(&program).unwrap();
    let (low, ir) = lift(source, SBPFVersion::V0);
    for i in 0..7 {
        let mut damaged = ir.clone();
        let ops = &mut damaged.functions[0].blocks[0].statements;
        match i {
            0 => {
                ops.remove(1);
            }
            1 => ops[1].operation = ops[0].operation.clone(),
            2 => ops[0].evidence[0].end -= 8,
            3 => ops[1].pc = 1,
            4 => ops[1].assembly = "mov64 r0, 1".into(),
            5 => damaged.counts.arithmetic = 0,
            _ => damaged.functions[0].effects.counts.by_mnemonic.clear(),
        }
        assert!(validation::validate_coverage(&analysis, &low, &damaged).is_err());
    }
}

#[test]
fn validation_detects_matching_errors_in_both_ir_layers() {
    let source = "add64 r1, 1\n.fill 1, 0xff\nexit";
    let program = executable(source, SBPFVersion::V0);
    let analysis = analyze_executable(&program).unwrap();
    for index in 0..3 {
        let (mut low, mut ir) = lift(source, SBPFVersion::V0);
        let raw = &mut low.functions[0].blocks[0].instructions;
        let ops = &mut ir.functions[0].blocks[0].statements;
        if index == 2 {
            let LowOperation::Unknown { immediate, .. } = &mut raw[1].raw_operation else {
                panic!()
            };
            let SemanticOperation::Unknown {
                immediate: actual, ..
            } = &mut ops[1].operation
            else {
                panic!()
            };
            *immediate += 1;
            *actual += 1;
        } else {
            let LowOperation::Assign {
                value:
                    Expression::Binary {
                        operator, right, ..
                    },
                ..
            } = &mut raw[0].raw_operation
            else {
                panic!()
            };
            let SemanticOperation::Arithmetic {
                operator: actual,
                operands,
                ..
            } = &mut ops[0].operation
            else {
                panic!()
            };
            if index == 0 {
                *operator = BinaryOperator::Subtract;
                *actual = ArithmeticOperator::Binary(*operator);
            } else {
                **right = Expression::constant(2, Some(2), 64);
                operands[1] = *right.clone();
            }
        }
        assert!(
            validation::validate_coverage(&analysis, &low, &ir).is_err(),
            "{index}"
        );
    }
}

#[test]
fn coverage_checks_memory_operands_moves_and_truncated_immediates() {
    let source = "
        mov64 r2, -4
        mov32 r3, r2
        stxw [r10-8], r3
        ldxb r4, [r10-7]
        stb [r10-1], -1
        jeq r4, 7, done
        mov64 r0, r4
        done:
        exit";
    for version in [SBPFVersion::V0, SBPFVersion::V2] {
        let binary = executable(source, version);
        let mut analysis = analyze_executable(&binary).unwrap();
        let (low, ir) = lift(source, version);
        // Simulate identical errors in the decoded and lifted views by
        // keeping them intact and changing the reference operand instead.
        for (pc, field) in [
            (0, "imm"),
            (0, "dst"),
            (1, "src"),
            (2, "src"),
            (2, "dst"),
            (2, "off"),
            (3, "src"),
            (3, "dst"),
            (3, "off"),
            (4, "imm"),
        ] {
            let insn = &mut analysis.instructions[pc];
            let original = insn.clone();
            match field {
                "imm" => insn.imm ^= 1,
                "src" => insn.src ^= 1,
                "dst" => insn.dst ^= 1,
                "off" => insn.off ^= 1,
                _ => unreachable!(),
            }
            assert!(
                validation::validate_coverage(&analysis, &low, &ir).is_err(),
                "{version:?} pc {pc} {field}"
            );
            analysis.instructions[pc] = original;
        }
        for pc in [2, 3] {
            let mut changed = low.clone();
            let insn = &mut changed.functions[0].blocks[0].instructions[pc];
            for op in [&mut insn.raw_operation, &mut insn.operation] {
                match op {
                    LowOperation::Load { width, .. } | LowOperation::Store { width, .. } => {
                        *width = low_ir::MemoryWidth::U16;
                    }
                    _ => panic!(),
                }
            }
            let lifted = build_semantic_ir(&changed, &[], 0);
            assert!(validation::validate_coverage(&analysis, &changed, &lifted).is_err());
        }
        for pc in [0, 4, 5] {
            let mut changed = ir.clone();
            let value = match &mut changed.functions[0].blocks[0].statements[pc].operation {
                SemanticOperation::Assign { value, .. }
                | SemanticOperation::Store { value, .. } => value,
                SemanticOperation::Branch { condition, .. } => &mut condition.right,
                _ => panic!(),
            };
            let SemanticExpression::Constant { value, .. } = value else {
                panic!()
            };
            *value ^= 1;
            assert!(validation::validate_coverage(&analysis, &low, &changed).is_err());
        }
    }
}

#[test]
fn coverage_checks_predicates_and_calls_against_the_encoded_fields() {
    use super::low_ir::ComparisonOperator;
    for version in [SBPFVersion::V0, SBPFVersion::V2, SBPFVersion::V3] {
        let source = "jne r1, 12, bad\ncall function_pay\nbad:\nexit\nfunction_pay:\nexit";
        let binary = executable(source, version);
        let mut analysis = analyze_executable(&binary).unwrap();
        let (low, ir) = lift(source, version);
        let mut changed = low.clone();
        let branch = &mut changed.functions[0].blocks[0].instructions[0];
        for op in [&mut branch.raw_operation, &mut branch.operation] {
            let LowOperation::Branch { condition, .. } = op else {
                panic!()
            };
            condition.operator = ComparisonOperator::Equal;
        }
        let lifted = build_semantic_ir(&changed, &[], 0);
        assert!(validation::validate_coverage(&analysis, &changed, &lifted).is_err());
        // The display text, full call graph and both IR layers can agree
        // while a call uses the wrong relocation key or displacement.
        analysis.instructions[1].imm ^= 1;
        assert!(validation::validate_coverage(&analysis, &low, &ir).is_err());
    }
}

#[test]
fn only_the_low_byte_of_a_wide_symbolic_store_supplies_decimals() {
    let source = invoke_source(
        "c",
        TOKEN,
        "stb [r10-112], 12\nstdw [r10-111], 42\nstxdw [r10-103], r4",
        10,
        "",
    );
    let (_, ir) = lift(&source, SBPFVersion::V0);
    let action = ir.functions[0].effects.invocations[0]
        .action
        .as_ref()
        .unwrap();
    assert!(matches!(action, CpiAction::TokenTransfer {
        decimals: Some(SemanticExpression::Cast { width: 8, signed: false, value }), ..
    } if **value == SemanticExpression::Register { register: Register(4) }));
}

#[test]
fn printable_rodata_is_only_text_when_used_as_a_string() {
    let source = "mov64 r1, 4096\nldxb r0, [r1+0]\nmov64 r2, 1\nsyscall sol_log_\nexit";
    let (mut low, _) = lift(source, SBPFVersion::V0);
    low.rodata.vm_address = 4096;
    low.rodata.length = 2;
    normalize_program(&mut low);
    let ir = build_semantic_ir(&low, b"*\0", 4096);
    let display = render_pseudocode(&ir);
    assert!(display.contains("load8(rodata[0x1000])"), "{display}");
    assert!(display.contains("log(\"*\")"));
}

#[test]
fn wrappers_require_a_preserved_instruction_and_an_unambiguous_invoke() {
    let caller = invoke_source(
        "c",
        TOKEN,
        "stb [r10-112], 3\nstdw [r10-111], 22",
        9,
        "mov64 r5, 0",
    )
    .replace("syscall sol_invoke_signed_c", "call function_wrapper");
    for (wrapper, expected) in [
        ("syscall sol_invoke_signed_c", 1),
        ("call function_inner\nexit\nfunction_inner:\nsyscall sol_invoke_signed_c", 1),
        ("stb [r1+0], 0\nsyscall sol_invoke_signed_c", 0),
        ("jeq r3, 0, skip\nstb [r1+8], 0\nskip:\nsyscall sol_invoke_signed_c", 0),
        ("mov64 r6, r1\ncallx r7\nmov64 r1, r6\nsyscall sol_invoke_signed_c", 0),
        ("jeq r3, 0, other\nsyscall sol_invoke_signed_c\nexit\nother:\nsyscall sol_invoke_signed_rust", 0),
    ] {
        let (_, ir) = lift(&format!("{caller}\nfunction_wrapper:\n{wrapper}\nexit"), SBPFVersion::V0);
        assert_eq!(ir.counts.token_transfers, expected, "{wrapper}");
        assert_eq!(ir.functions[0].effects.wrapped_requests.len(), expected);
        if expected == 1 {
            assert_eq!(ir.functions[0].effects.wrapped_requests[0].signed, Some(false));
            assert_eq!(ir.counts.cpi_calls, 1);
        }
    }
}

#[test]
fn unknown_opcodes_and_trapping_values_remain_explicit() {
    let (_, ir) = lift(".fill 1, 0xff\nexit", SBPFVersion::V0);
    assert_eq!(ir.unknown_operations, 1);
    assert!(matches!(
        statements(&ir).next().unwrap().operation,
        SemanticOperation::Unknown { opcode: 255, .. }
    ));
    for source in [
        "mov64 r0, 9\nmov64 r7, 0\nudiv64 r0, r7\nexit",
        "mov32 r0, -2147483648\nsdiv32 r0, -1\nexit",
    ] {
        let (_, ir) = lift(source, SBPFVersion::V2);
        assert!(matches!(
            statements(&ir).last().unwrap().operation,
            SemanticOperation::Return {
                value: SemanticExpression::Binary { .. }
            }
        ));
    }
}

#[test]
fn only_a_complete_chain_of_distinct_words_implies_a_pubkey_check() {
    use semantic::{AccountConstraint, AnnotationKind};
    for (offsets, correct) in [
        (vec![0, 8, 16, 24], true),
        (vec![0, 8, 16], false),
        (vec![0, 0, 0, 0], false),
        (vec![0, 8, 16, 32], false),
    ] {
        let mut source = String::from("ldxdw r7, [r2+24]\n");
        for offset in offsets {
            source.push_str(&format!("ldxdw r3, [r7+{offset}]\njne r3, 17, bad\n"));
        }
        source.push_str("mov64 r0, 0\nexit\nbad:\nmov64 r0, 3007\nexit");
        let (_, ir) = lift(&source, SBPFVersion::V0);
        let matches = statements(&ir)
            .flat_map(|s| &s.annotations)
            .filter(|a| {
                matches!(
                    &a.operation,
                    AnnotationKind::RequireAccount {
                        constraint: AccountConstraint::Owner,
                        expected: Some(SemanticExpression::FixedBytes {
                            byte_length: 32,
                            ..
                        }),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(matches, usize::from(correct), "{source}");
        assert_eq!(ir.accounts.len(), usize::from(correct));
    }
}

#[test]
fn numbers_and_stack_arguments_alone_do_not_identify_anchor_or_program_input() {
    let (_, ir) = lift(
        "
        stw [r10-8], 6000
        mov64 r2, r1
        mov64 r1, r10
        add64 r1, -80
        call function_any
        ldxdw r3, [r10-40]
        mov64 r1, r10
        mov64 r2, 2000
        call function_any
        exit
        function_any:
        mov64 r0, 0
        exit",
        SBPFVersion::V0,
    );
    assert!(statements(&ir).all(|s| s.annotations.is_empty()));
    assert!(statements(&ir).any(|s| matches!(
        s.operation,
        SemanticOperation::Load {
            value: SemanticExpression::Load { .. },
            ..
        }
    )));
}

#[test]
fn transfer_account_roles_follow_the_instruction_abi() {
    use super::cpi::TransferRole;
    for abi in ["c", "rust"] {
        let extra = if abi == "c" {
            "mov64 r6, r10
             add64 r6, -320
             stxdw [r10-72], r6
             stxdw [r10-320], r3
             sth [r10-312], 1
             sth [r10-264], 256"
        } else {
            "mov64 r6, r10
             add64 r6, -320
             stxdw [r10-80], r6
             stdw [r10-320], 0
             stdw [r10-312], 0
             stdw [r10-304], 0
             stdw [r10-296], 0
             sth [r10-288], 256
             sth [r10-186], 1"
        };
        let source = invoke_source(
            abi,
            TOKEN,
            "stb [r10-112], 12\nstdw [r10-111], 42\nstb [r10-103], 9",
            10,
            extra,
        );
        let (_, ir) = lift(&source, SBPFVersion::V0);
        let accounts = ir.functions[0].effects.invocations[0]
            .action
            .as_ref()
            .unwrap()
            .accounts();
        assert_eq!(accounts.len(), 2, "unreadable metas must be omitted");
        assert_eq!(
            (
                accounts[0].role,
                accounts[0].is_signer,
                accounts[0].is_writable
            ),
            (TransferRole::Source, Some(false), Some(true))
        );
        assert_eq!(
            (
                accounts[1].role,
                accounts[1].is_signer,
                accounts[1].is_writable
            ),
            (TransferRole::Authority, Some(true), Some(false))
        );
        if abi == "rust" {
            assert_eq!(
                accounts[0].pubkey.as_deref(),
                Some("11111111111111111111111111111111")
            );
        } else {
            assert!(matches!(
                accounts[0].pubkey_pointer,
                Some(SemanticExpression::Register {
                    register: Register(3)
                })
            ));
        }
    }
}

#[test]
fn validation_rejects_inconsistent_transfer_metadata_even_with_matching_indexes() {
    let source = invoke_source(
        "c",
        TOKEN,
        "stb [r10-112], 12\nstdw [r10-111], 40\nstb [r10-103], 6",
        10,
        "mov64 r5, 0",
    );
    let program = executable(&source, SBPFVersion::V0);
    let analysis = analyze_executable(&program).unwrap();
    let (low, ir) = lift(&source, SBPFVersion::V0);
    for corruption in 0..8 {
        let mut changed = ir.clone();
        let function = &mut changed.functions[0];
        let (ix, count) = function
            .blocks
            .iter_mut()
            .flat_map(|b| &mut b.statements)
            .find_map(|s| {
                if let SemanticOperation::Invoke {
                    decoded: Some(ix),
                    signer_seed_count,
                    ..
                } = &mut s.operation
                {
                    Some((ix, signer_seed_count))
                } else {
                    None
                }
            })
            .unwrap();
        let Some(CpiAction::TokenTransfer {
            accounts,
            variant,
            decimals,
            ..
        }) = &mut ix.action
        else {
            panic!()
        };
        let literal = |value| SemanticExpression::Constant {
            value,
            signed_value: None,
        };
        match corruption {
            0 => ix.data_tag = Some(3),
            1 => ix.data_length = Some(literal(9)),
            2 => ix.program_id = Some(cpi::SYSTEM.into()),
            3 => *variant = TokenTransferKind::TransferCheckedWithFee,
            4 => *decimals = Some(literal(256)),
            5 => ix.account_count = Some(literal(3)),
            6 => accounts.push(cpi::TransferAccount {
                index: 0,
                role: cpi::TransferRole::Mint,
                pubkey: None,
                pubkey_pointer: None,
                is_signer: None,
                is_writable: Some(false),
            }),
            _ => *count = literal(1),
        }
        function.effects =
            summary::FunctionEffects::from_blocks(function.start_pc, &function.blocks);
        (changed.counts, changed.entrypoint_effects) = summary::summarize(&mut changed.functions);
        assert!(
            validation::validate_coverage(&analysis, &low, &changed).is_err(),
            "case {corruption}"
        );
    }
}
