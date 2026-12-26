use super::{
    analyze_executable, build_semantic_ir, executable, lift, statements, validation,
    AnnotationKind, DispatchBasis, SBPFVersion,
};

// Wire tags 9 and 44 become variants 4 and 1. Length checks in the parser
// can reach a common error path. Only variant 4 may invoke another program.
const DECODE: &str = "
    ldxb r4, [r2+0]
    jeq r4, 9, first
    jne r4, 44, error
    mov64 r5, 1
    jne r3, 1, error
    ja merged
    first:
    mov64 r5, 4
    jlt r3, 9, error
    ldxdw r0, [r2+1]
    merged:";
const PROCESS: &str = "
    mov64 r4, 2
    jlt r4, r5, beta
    mov64 r1, 4096
    mov64 r2, 18
    syscall sol_log_
    sub64 r0, 4
    exit
    beta:
    mov64 r1, 4114
    mov64 r2, 17
    syscall sol_log_
    mul64 r0, 3
    syscall sol_invoke_signed_rust
    exit";
const CALL: &str = "
    ldxdw r3, [r2-8]
    mov64 r1, r10
    add64 r1, -16
    call function_parse
    ldxw r5, [r10-8]
    ldxdw r3, [r10-16]
    jne r3, 23, invalid";
const RESULT: &str = "
    stxw [r1+8], r5
    mov64 r3, 23
    ja write
    error:
    mov64 r3, 9
    write:
    stxdw [r1+0], r3
    exit";

fn merged() -> String {
    format!("ldxdw r3, [r2-8]\n{DECODE}\n{PROCESS}\nerror:\nexit")
}
fn separate() -> String {
    format!("{CALL}\n{PROCESS}\ninvalid:\nexit\nfunction_parse:\n{DECODE}\n{RESULT}")
}

#[test]
fn follows_renumbered_enums_through_joins_and_checked_results() {
    for (source, basis) in [
        (merged(), DispatchBasis::MergedVariant),
        (separate(), DispatchBasis::CheckedVariant),
    ] {
        let (low, anonymous) = lift(&source, SBPFVersion::V0);
        let program = executable(&source, SBPFVersion::V0);
        let analysis = analyze_executable(&program).unwrap();
        let named = build_semantic_ir(&low, b"Instruction: AlphaInstruction: Beta", 4096);
        validation::validate_coverage(&analysis, &low, &named).unwrap();
        for (ir, logged) in [(&anonymous, false), (&named, true)] {
            assert_eq!(ir.instruction_handlers.len(), 2);
            let mut variants = Vec::new();
            for statement in statements(ir) {
                for a in &statement.annotations {
                    if let AnnotationKind::InstructionDecode {
                        discriminator,
                        variant,
                        ..
                    } = &a.operation
                    {
                        variants.push((discriminator[0], *variant));
                    }
                }
            }
            assert_eq!(variants, [(9, Some(4)), (44, Some(1))]);
            for h in &ir.instruction_handlers {
                let invokes = h.discriminator == [9];
                assert_eq!(h.basis, basis);
                assert_eq!(h.dispatcher_pc, ir.entrypoint_pc);
                if logged {
                    assert_eq!(h.target_name, if invokes { "beta" } else { "alpha" });
                } else {
                    assert_eq!(h.target_name, format!("block_{}", h.target_pc));
                }
                let effects = h.effects.as_ref().unwrap();
                assert_eq!(effects.reachable.cpi_calls, usize::from(invokes));
                assert_eq!(effects.direct.arithmetic, 1);
                assert_eq!(
                    effects.direct.by_mnemonic[if invokes { "mul64" } else { "sub64" }],
                    1
                );
            }
            let mut corrupt = ir.clone();
            let annotation = corrupt
                .functions
                .iter_mut()
                .flat_map(|f| &mut f.blocks)
                .flat_map(|b| &mut b.statements)
                .flat_map(|s| &mut s.annotations)
                .find(|a| matches!(a.operation, AnnotationKind::InstructionDecode { .. }))
                .unwrap();
            if let AnnotationKind::InstructionDecode { variant, .. } = &mut annotation.operation {
                *variant = Some(1);
            }
            assert!(validation::validate_coverage(&analysis, &low, &corrupt).is_err());
        }
    }
}

#[test]
fn refuses_ambiguous_merges_or_an_unrelated_status_gate() {
    let checked = separate();
    for changed in [
        merged().replace("mov64 r5, 1", "add64 r0, 5\nmov64 r5, 1"),
        merged().replace("mov64 r5, 4", "syscall sol_log_\nmov64 r5, 4"),
        merged().replace("mov64 r5, 4", "mov64 r5, 1"),
        merged().replace("jlt r4, r5", "jlt r4, r6"),
        checked.replace("jne r3, 23", "jeq r3, 23"),
        checked.replace("mov64 r3, 9", "mov64 r3, 23"),
        checked.replace("[r1+8]", "[r2+8]"),
        checked.replace("ldxw r5, [r10-8]", "ldxw r5, [r10-12]"),
        checked.replace("ldxw r5", "stw [r10-8], 0\nldxw r5"),
        checked.replace("mov64 r3, 23", "stb [r1+9], 0\nmov64 r3, 23"),
        checked.replace("mov64 r3, 23", "stw [r1+8], 1\nmov64 r3, 23"),
        checked.replace("mov64 r3, 23", "syscall sol_log_\nmov64 r3, 23"),
    ] {
        let (_, ir) = lift(&changed, SBPFVersion::V0);
        assert!(
            ir.instruction_handlers.iter().all(|h| !matches!(
                h.basis,
                DispatchBasis::MergedVariant | DispatchBasis::CheckedVariant
            )),
            "{changed}"
        );
    }
}

#[test]
fn accepts_a_bounded_wire_byte_only_when_the_processor_separates_its_domain() {
    let source = format!(
        "{}\n
        jgt r5, 1, high
        jne r5, 0, one
        exit
        one:
        mul64 r0, 3
        exit
        high:
        jne r5, 2, three
        syscall sol_invoke_signed_c
        exit
        three:
        add64 r0, 2
        exit
        invalid:
        exit
        function_parse:
        ldxb r5, [r2+0]
        jge r5, 4, error
        jne r3, 1, error
        {}",
        CALL.replace("ldxw", "ldxb"),
        RESULT.replace("stxw", "stxb")
    );
    let (_, ir) = lift(&source, SBPFVersion::V0);
    assert_eq!(ir.instruction_handlers.len(), 4);
    for (tag, h) in ir.instruction_handlers.iter().enumerate() {
        assert_eq!(h.basis, DispatchBasis::CheckedVariant);
        assert_eq!(h.discriminator, [tag as u8]);
        let effects = h.effects.as_ref().unwrap();
        assert_eq!(effects.reachable.cpi_calls, usize::from(tag == 2));
        assert_eq!(effects.direct.arithmetic, usize::from(tag == 1 || tag == 3));
    }
    for changed in [
        source.replace("[r2+0]", "[r2+1]"),
        source.replace("jge r5, 4", "jge r5, 5"),
        source.replace("jge r5, 4", "jge r3, 4"),
        source.replace("stxb [r1+8]", "add64 r5, 1\nstxb [r1+8]"),
        source.replace("jne r5, 2", "jne r0, 2"),
    ] {
        let (_, ir) = lift(&changed, SBPFVersion::V0);
        assert!(ir.instruction_handlers.is_empty(), "{changed}");
        assert_eq!(ir.entrypoint_effects.unwrap().reachable.cpi_calls, 1);
    }
}
