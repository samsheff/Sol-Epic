mod variants;

use super::{
    analyze_executable, build_semantic_ir, executable, invoke_source, lift, render_pseudocode,
    semantic::{
        AnnotationKind, DispatchBasis, HandlerTarget, SemanticExpression, SemanticOperation,
    },
    statements, validation, SBPFVersion, TOKEN,
};

#[test]
fn tag_width_is_the_number_of_compared_bytes_in_wire_order() {
    for (load, compare, bytes) in [
        ("ldxb r6, [r2+0]", "jne r6, 0, invalid", vec![0]),
        ("ldxh r6, [r2+0]", "jne r6, 513, invalid", vec![1, 2]),
        (
            "ldxw r6, [r2+0]",
            "jne32 r6, -2, invalid",
            vec![254, 255, 255, 255],
        ),
        ("ldxdw r6, [r2+0]", "jne32 r6, 3, invalid", vec![3, 0, 0, 0]),
        (
            "ldxdw r6, [r2+0]\nand64 r6, 255",
            "jne r6, 12, invalid",
            vec![12],
        ),
        (
            "ldxh r6, [r2+0]\nxor64 r6, 258",
            "jne r6, 0, invalid",
            vec![2, 1],
        ),
        (
            "ldxb r6, [r2+0]\nmov64 r3, 3",
            "jne r3, r6, invalid",
            vec![3],
        ),
        (
            "ldxdw r6, [r2+0]\nlddw r4, 0xf0123456789abcde",
            "jne r6, r4, invalid",
            0xf0123456789abcdeu64.to_le_bytes().to_vec(),
        ),
    ] {
        let (_, ir) = lift(
            &format!(
                "
            ldxdw r3, [r2-8]
            jlt r3, 8, invalid
            {load}
            {compare}
            call function_body
            lsh64 r0, 32
            rsh64 r0, 32
            exit
            invalid:
            mov64 r0, 1
            exit
            function_body:
            add64 r0, 1
            exit"
            ),
            SBPFVersion::V3,
        );
        let [handler] = ir.instruction_handlers.as_slice() else {
            panic!("{load} {compare}")
        };
        assert_eq!(handler.basis, DispatchBasis::InstructionData);
        assert_eq!(handler.discriminator, bytes);
        assert_eq!(handler.discriminator_length as usize, bytes.len());
        assert_eq!(handler.target_kind, HandlerTarget::Function);
        assert_eq!(handler.target_name, "function_body");
        assert_eq!(ir.functions[1].handler_branch_pcs, [handler.branch_pc]);
        assert_eq!(handler.effects.as_ref().unwrap().direct.arithmetic, 1);
        assert!(ir.entrypoint_effects.is_none());
    }
}

#[test]
fn instruction_data_is_forwarded_through_registers_stack_and_reloads() {
    let (_, ir) = lift(
        "
        ldxdw r3, [r2-8]
        mov64 r4, r2
        call function_wrapper
        exit
        function_wrapper:
        stxdw [r10-4096], r4
        stxdw [r10-4088], r3
        mov64 r5, r10
        call function_dispatch
        exit
        function_dispatch:
        ldxdw r1, [r5-4096]
        ldxdw r2, [r5-4088]
        jeq r2, 0, invalid
        ldxb r0, [r1+0]
        stxb [r10-1], r0
        ldxb r8, [r10-1]
        jne r8, 9, invalid
        call function_body
        exit
        invalid:
        mov64 r0, 1
        exit
        function_body:
        exit",
        SBPFVersion::V0,
    );
    let [h] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    assert_eq!(h.dispatcher_pc, ir.functions[2].start_pc);
    assert_eq!(h.target_pc, ir.functions[3].start_pc);
    assert_eq!(h.discriminator, [9]);
    let text = render_pseudocode(&ir);
    assert!(text.contains("load8(instruction_data[0x0])"));
    assert!(text.contains("if instruction_data.length == 0"));
    assert!(ir.functions[0].instruction_handlers.is_empty());
    assert_eq!(
        ir.functions[2].instruction_handlers,
        ir.instruction_handlers
    );
    assert_eq!(
        ir.function_index().instruction_handlers,
        ir.instruction_handlers
    );
}

#[test]
fn conflicting_callers_and_overwritten_arguments_do_not_establish_provenance() {
    for extra in [
        "stb [r10-14], 42",
        "mov64 r5, r10\ncall function_dispatch\nstxdw [r10-16], r1",
    ] {
        let (_, ir) = lift(
            &format!(
                "
            ldxdw r3, [r2-8]
            stxdw [r10-16], r2
            {extra}
            mov64 r5, r10
            call function_dispatch
            exit
            function_dispatch:
            ldxdw r1, [r5-16]
            ldxb r3, [r1+0]
            jne r3, 3, end
            call function_helper
            end:
            exit
            function_helper:
            exit"
            ),
            SBPFVersion::V0,
        );
        assert!(ir.instruction_handlers.is_empty());
        assert!(ir.entrypoint_effects.is_some());
        assert!(ir.functions[1]
            .blocks
            .iter()
            .flat_map(|b| &b.statements)
            .all(|s| !matches!(
                s.operation,
                SemanticOperation::Load {
                    value: SemanticExpression::InstructionDataPointer,
                    ..
                }
            )));
    }
}

#[test]
fn inline_arms_count_only_their_own_arithmetic_and_invocation_paths() {
    let source = format!(
        "
        ldxdw r3, [r2-8]
        jeq r3, 0, invalid
        ldxb r6, [r2+0]
        jeq r6, 0, inline
        jeq r6, 1, direct
        jne r6, 2, invalid
        callx r4
        exit
        invalid:
        mov64 r0, 1
        exit
        direct:
        call function_other
        exit
        inline:
        {}
        call function_helper
        exit
        function_other:
        mul64 r2, 2
        exit
        function_helper:
        {}",
        "add64 r2, 1\n".repeat(128),
        invoke_source(
            "c",
            TOKEN,
            "stb [r10-112], 3\nstdw [r10-111], 7",
            9,
            "mov64 r5, 0"
        )
    );
    let (low, ir) = lift(&source, SBPFVersion::V0);
    let [inline, direct, indirect] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    assert_eq!(inline.target_kind, HandlerTarget::InlineBlock);
    assert_eq!(inline.target_pc, inline.match_block);
    let effects = inline.effects.as_ref().unwrap();
    assert!(effects.inline_block_pcs.contains(&inline.match_block));
    assert_eq!(effects.direct.arithmetic, 128);
    assert_eq!(effects.direct.by_mnemonic["add64"], 128);
    assert_eq!(effects.direct.cpi_calls, 0);
    assert_eq!(effects.reachable.token_transfers, 1);
    assert_eq!(effects.invocations[0].call_path.len(), 1);
    assert_eq!(direct.effects.as_ref().unwrap().direct.arithmetic, 1);
    assert_eq!(
        direct.effects.as_ref().unwrap().reachable.token_transfers,
        0
    );
    assert_eq!(indirect.target_kind, HandlerTarget::InlineBlock);
    assert_eq!(
        indirect.effects.as_ref().unwrap().direct.unresolved_calls,
        1
    );
    assert_eq!(indirect.effects.as_ref().unwrap().reachable.cpi_calls, 0);
    assert!(render_pseudocode(&ir).contains("# inline handler"));
    let executable = executable(&source, SBPFVersion::V0);
    let analysis = analyze_executable(&executable).unwrap();
    for n in 0..4 {
        let mut corrupt = ir.clone();
        match n {
            0 => corrupt.instruction_handlers.clear(),
            1 => corrupt.functions[0].handler_branch_pcs.clear(),
            2 => corrupt.functions[0].instruction_handlers[0]
                .effects
                .as_mut()
                .unwrap()
                .inline_block_pcs
                .clear(),
            _ => {
                corrupt.functions[0].instruction_handlers[0]
                    .effects
                    .as_mut()
                    .unwrap()
                    .direct
                    .arithmetic = 0
            }
        }
        if n >= 2 {
            corrupt.instruction_handlers = corrupt.functions[0].instruction_handlers.clone();
        }
        assert!(validation::validate_coverage(&analysis, &low, &corrupt).is_err());
    }
}

#[test]
fn a_transfer_built_on_the_dispatch_arm_belongs_to_that_arm() {
    let request = invoke_source(
        "c",
        TOKEN,
        "stb [r10-112], 3\nstdw [r10-111], 22",
        9,
        "mov64 r5, 0",
    )
    .replace("syscall sol_invoke_signed_c", "call function_invoke");
    let (_, ir) = lift(
        &format!(
            "
            ldxdw r3, [r2-8]
            jeq r3, 0, done
            ldxb r4, [r2+0]
            jeq r4, 0, transfer
            jne r4, 1, done
            call function_other
            done:
            exit
            transfer:
            {request}
            function_other:
            exit
            function_invoke:
            syscall sol_invoke_signed_c
            exit"
        ),
        SBPFVersion::V0,
    );
    assert_eq!(ir.counts.token_transfers, 1);
    let [send, other] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    let effects = send.effects.as_ref().unwrap();
    assert_eq!(effects.reachable.token_transfers, 1);
    assert_eq!(send.target_kind, HandlerTarget::InlineBlock);
    assert_eq!(effects.direct.token_transfers, 1);
    assert_eq!(effects.direct.cpi_calls, 0);
    assert_eq!(effects.reachable.cpi_calls, 1);
    assert_eq!(
        effects.wrapped_requests[0].call_path,
        effects.invocations[0].call_path
    );
    assert_eq!(
        effects.wrapped_requests[0].context_function_pc,
        send.dispatcher_pc
    );
    assert_eq!(other.effects.as_ref().unwrap().reachable.token_transfers, 0);
}

#[test]
fn validation_rejects_a_real_call_on_the_wrong_dispatch_edge() {
    let source = "
        ldxdw r3, [r2-8]
        ldxb r6, [r2+0]
        jeq r6, 9, selected
        call function_other
        exit
        selected:
        call function_selected
        exit
        function_other:
        exit
        function_selected:
        add64 r0, 1
        exit";
    let binary = executable(source, SBPFVersion::V0);
    let analysis = analyze_executable(&binary).unwrap();
    let (mut low, mut ir) = lift(source, SBPFVersion::V0);
    let mut changed = ir.clone();
    let branch = &mut changed.functions[0].blocks[0].statements[2];
    let AnnotationKind::InstructionDispatch { match_block, .. } =
        &mut branch.annotations[0].operation
    else {
        panic!()
    };
    // Both edges are real and the function and call evidence are unchanged.
    // Only the matched successor was replaced in the annotation and indexes.
    *match_block = 3;
    changed.functions[0].instruction_handlers[0].match_block = 3;
    changed.instruction_handlers[0].match_block = 3;
    let error = validation::validate_coverage(&analysis, &low, &changed).unwrap_err();
    assert!(error.to_string().contains("no matching dispatch call"));

    // The selected call can be correct while every copy of the tag lies.
    let mut changed = ir.clone();
    let branch = &mut changed.functions[0].blocks[0].statements[2];
    let AnnotationKind::InstructionDispatch { discriminator, .. } =
        &mut branch.annotations[0].operation
    else {
        panic!()
    };
    discriminator[0] = 8;
    changed.functions[0].instruction_handlers[0].discriminator[0] = 8;
    changed.instruction_handlers[0].discriminator[0] = 8;
    let error = validation::validate_coverage(&analysis, &low, &changed).unwrap_err();
    assert!(error
        .to_string()
        .contains("discriminator selects another edge"));

    // The two IRs can also agree on a dropped predecessor.
    low.functions[0].blocks[1].predecessors.clear();
    ir.functions[0].blocks[1].predecessors.clear();
    assert!(validation::validate_coverage(&analysis, &low, &ir).is_err());
}

#[test]
fn shared_tail_is_not_the_handler_and_inline_cpi_is_direct() {
    let (_, ir) = lift(
        "
        ldxdw r3, [r2-8]
        ldxb r6, [r2+0]
        jeq r6, 1, arithmetic
        jne r6, 2, end
        syscall sol_invoke_signed_rust
        ja cleanup
        arithmetic:
        add64 r0, 9
        cleanup:
        call function_cleanup
        end:
        exit
        function_cleanup:
        mul64 r0, 3
        exit",
        SBPFVersion::V0,
    );
    let [a, b] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    for h in [a, b] {
        assert_eq!(h.target_kind, HandlerTarget::InlineBlock);
        assert_eq!(h.effects.as_ref().unwrap().reachable_function_count, 2);
    }
    assert_eq!(a.effects.as_ref().unwrap().direct.arithmetic, 1);
    assert_eq!(a.effects.as_ref().unwrap().reachable.cpi_calls, 0);
    assert_eq!(b.effects.as_ref().unwrap().direct.cpi_calls, 1);
    assert_eq!(b.effects.as_ref().unwrap().reachable.arithmetic, 1);
    assert_eq!(
        b.effects.as_ref().unwrap().invocations[0].context_function_pc,
        b.dispatcher_pc
    );
}

#[test]
fn guarded_single_inline_handler_is_distinct_from_a_lone_field_check() {
    for (guard, load, count) in [
        ("jeq r3, 0, invalid", "ldxb", 1),
        ("jne r3, 4, invalid", "ldxw", 1),
        ("jne r3, 12, invalid", "ldxdw", 1),
        ("mov64 r4, 4\njgt r4, r3, invalid", "ldxw", 1),
        ("jle r3, 1, invalid", "ldxh", 1),
        ("jlt r3, 2, invalid", "ldxw", 0),
        ("jne r3, 2, invalid", "ldxw", 0),
        ("jgt r3, 4, invalid", "ldxw", 0),
        ("", "ldxb", 0),
    ] {
        let (_, ir) = lift(
            &format!(
                "
            ldxdw r3, [r2-8]
            {guard}
            {load} r1, [r2+0]
            jne r1, 5, invalid
            add64 r0, 29
            exit
            invalid:
            mov64 r0, 1
            exit"
            ),
            SBPFVersion::V0,
        );
        assert_eq!(ir.instruction_handlers.len(), count, "{guard}");
        assert_eq!(ir.entrypoint_effects.is_some(), count == 0);
        if count == 1 {
            let h = &ir.instruction_handlers[0];
            assert_eq!(h.target_kind, HandlerTarget::InlineBlock);
            assert_eq!(h.effects.as_ref().unwrap().direct.arithmetic, 1);
        }
    }
}

#[test]
fn unproven_pointers_account_counts_and_non_prefix_reads_are_not_dispatch() {
    for prefix in [
        "ldxdw r3, [r1+0]",
        "ldxdw r1, [r1+8]\nldxb r3, [r1+0]",
        "ldxdw r3, [r2-8]\nldxb r3, [r2+1]",
        "ldxdw r3, [r2-8]\nldxb r3, [r2+0]\nand64 r3, 7",
        "ldxdw r3, [r2-8]\nldxb r3, [r2+0]\nadd64 r3, 11",
    ] {
        let (_, ir) = lift(
            &format!(
                "
            {prefix}
            jeq r3, 1, one
            jne r3, 2, done
            call function_two
            exit
            one:
            call function_one
            done:
            exit
            function_one:
            mov64 r0, 1
            exit
            function_two:
            mov64 r0, 2
            exit"
            ),
            SBPFVersion::V0,
        );
        assert!(ir.instruction_handlers.is_empty(), "{prefix}");
        assert_eq!(ir.entrypoint_effects.unwrap().reachable_function_count, 3);
    }
}

#[test]
fn split_anchor_tag_requires_contiguous_bytes_and_resolves_boolean_join() {
    let source = "
        ldxdw r0, [r5-4096]
        ldxh r1, [r0+0]
        jne r1, 1283, fail
        mov64 r3, 0
        ldxb r4, [r0+2]
        jeq r4, 7, merged
        fail:
        mov64 r3, 1
        merged:
        jeq r3, 0, selected
        ldxdw r4, [r0+0]
        lddw r5, 0x0a69e9a778bcf440
        jeq r4, r5, builtin
        exit
        selected:
        call function_select
        exit
        builtin:
        exit
        function_select:
        mov64 r1, 4096
        mov64 r2, 24
        syscall sol_log_
        exit";
    let (low, _) = lift(source, SBPFVersion::V0);
    let ir = build_semantic_ir(&low, b"Instruction: SelectThree", 4096);
    let [h] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    assert_eq!(h.discriminator, [3, 5, 7]);
    assert_eq!(h.target_name, "select_three");
    assert_eq!(h.basis, DispatchBasis::InstructionLog);
    assert_eq!(h.target_kind, HandlerTarget::Function);
    assert_eq!(h.branch_pc, 7);
    assert_eq!(h.evidence.len(), 7); // 2 loads, 3 branches, direct call and log
    let (_, other) = lift(&source.replace("[r0+2]", "[r0+3]"), SBPFVersion::V0);
    assert!(other
        .instruction_handlers
        .iter()
        .all(|h| h.discriminator != [3, 5, 7]));
}

#[test]
fn a_late_dominating_parser_spill_and_inline_account_cursor_both_identify_data() {
    let entry = "
        mov64 r2, r1
        mov64 r1, r10
        add64 r1, -96
        call function_parser
        ldxdw r2, [r10-64]
        ldxdw r3, [r10-56]";
    let parser = "
        function_parser:
        mov64 r6, r1
        mov64 r7, r2
        ja save
        save:
        stxdw [r10-8], r6
        syscall sol_get_clock_sysvar
        ldxdw r4, [r10-8]
        ldxdw r5, [r7+0]
        stdw [r4+0], 0
        stdw [r4+8], 0
        stdw [r4+16], 0
        stxdw [r4+40], r5
        add64 r7, 8
        stxdw [r4+32], r7
        add64 r7, r5
        stxdw [r4+24], r7
        exit";
    let inline = "
        mov64 r2, r1
        add64 r2, 8
        ldxdw r3, [r1+0]
        jeq r3, 0, end_of_accounts
        add64 r2, r4
        end_of_accounts:
        ldxdw r3, [r2+0]
        add64 r2, 8";
    for (prefix, suffix) in [(entry, parser), (inline, "")] {
        let (_, ir) = lift(
            &format!(
                "
            {prefix}
            jeq r3, 0, done
            ldxb r6, [r2+0]
            jne r6, 4, done
            call function_handler
            done:
            exit
            function_handler:
            mov64 r0, 0
            exit
            {suffix}"
            ),
            SBPFVersion::V0,
        );
        let [h] = ir.instruction_handlers.as_slice() else {
            panic!("{prefix}")
        };
        assert_eq!(h.discriminator, [4]);
        assert_eq!(h.target_kind, HandlerTarget::Function);
        assert!(render_pseudocode(&ir).contains("load8(instruction_data[0x0])"));
    }
}

#[test]
fn thin_entry_wrappers_track_the_actual_runtime_register() {
    let source = "
        mov64 r1, r2
        call function_forward
        exit
        function_forward:
        mov64 r4, r1
        call function_process
        exit
        function_process:
        ldxdw r3, [r4-8]
        jeq r3, 0, bad
        ldxb r5, [r4+0]
        jne r5, 6, bad
        add64 r0, 3
        exit
        bad:
        mov64 r0, 1
        exit";
    for version in [SBPFVersion::V0, SBPFVersion::V2] {
        let (_, ir) = lift(source, version);
        let [h] = ir.instruction_handlers.as_slice() else {
            panic!()
        };
        assert_eq!(h.discriminator, [6]);
        assert_eq!(h.dispatcher_pc, ir.functions[2].start_pc);
        assert_eq!(h.effects.as_ref().unwrap().direct.arithmetic, 1);
        assert!(render_pseudocode(&ir).contains("load8(instruction_data[0x0])"));
        for change in [
            source.replace("mov64 r1, r2", "mov64 r1, r3"),
            source.replace("mov64 r4, r1", "mov64 r4, r1\nadd64 r4, 1"),
            format!("{source}\nfunction_unrelated:\ncall function_process\nexit"),
        ] {
            let (_, ir) = lift(&change, version);
            assert!(ir.instruction_handlers.is_empty(), "{change}");
        }
    }
}

#[test]
fn preallocated_input_uses_the_slice_and_count_from_deserialize_into() {
    let source = "
        call function_body
        exit
        function_body:
        mov64 r2, r1
        mov64 r1, r10
        add64 r1, -32
        mov64 r3, r10
        add64 r3, -3104
        mov64 r4, 64
        call function_parser
        ldxdw r4, [r10-24]
        jgt r4, 64, bad
        ldxdw r3, [r10-8]
        jeq r3, 0, bad
        ldxdw r2, [r10-16]
        ldxb r0, [r2+0]
        jne r0, 9, bad
        call function_target
        bad:
        exit
        function_target:
        add64 r0, 3
        exit
        function_parser:
        ldxdw r5, [r2+0]
        stxdw [r1+8], r5
        add64 r2, r5
        ldxdw r4, [r2+0]
        stxdw [r1+24], r4
        add64 r2, 8
        stxdw [r1+16], r2
        add64 r2, r4
        stxdw [r1+0], r2
        exit";
    let (_, ir) = lift(source, SBPFVersion::V0);
    let [h] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    assert_eq!(h.target_name, "function_target");
    assert_eq!(h.discriminator, [9]);
    let display = render_pseudocode(&ir);
    assert!(display.contains("parse_program_input(program_input)"));
    assert!(display.contains("if accounts.length > 64"));
    assert!(display.contains("if instruction_data.length == 0"));
    for change in [
        source.replace("mov64 r3, r10", "mov64 r3, r5"),
        source.replace("add64 r2, 8", "add64 r2, 16"),
        source.replace("add64 r2, r4", "add64 r2, r5"),
        source.replace("ldxdw r4, [r2+0]", "ldxdw r4, [r2+8]"),
    ] {
        let (_, ir) = lift(&change, SBPFVersion::V0);
        assert!(ir.instruction_handlers.is_empty(), "{change}");
    }
}

#[test]
fn c_parameters_require_consistent_slice_stores_and_a_preserved_result() {
    let program = "
        mov64 r2, r10
        add64 r2, -40
        call function_deserialize
        jeq r0, 0, bad
        ldxdw r4, [r10-16]
        jeq r4, 0, bad
        ldxdw r2, [r10-24]
        ldxb r3, [r2+0]
        jne r3, 4, bad
        call function_process
        bad:
        exit
        function_process:
        add64 r0, 3
        exit
        function_deserialize:
        ldxdw r3, [r1+0]
        stxdw [r2+8], r3
        add64 r1, r3
        ldxdw r4, [r1+8]
        add64 r1, 16
        stxdw [r2+16], r1
        stxdw [r2+24], r4
        add64 r1, r4
        stxdw [r2+32], r1
        mov64 r0, 1
        exit";
    let (_, ir) = lift(program, SBPFVersion::V0);
    let [h] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    assert_eq!(h.discriminator, [4]);
    assert_eq!(h.target_name, "function_process");
    assert!(render_pseudocode(&ir).contains("parse_program_input(program_input)"));
    for bad in [
        program.replace("ldxdw r3, [r1+0]", "ldxdw r3, [r1+8]"),
        program.replace("add64 r1, 16", "add64 r1, 8"),
        program.replace("stxdw [r2+24], r4", "stxw [r2+24], r4"),
        program.replace("add64 r1, r4", "add64 r1, r3"),
        program.replace("ldxdw r2, [r10-24]", "stb [r10-21], 0\nldxdw r2, [r10-24]"),
    ] {
        let (_, ir) = lift(&bad, SBPFVersion::V0);
        assert!(ir.instruction_handlers.is_empty(), "{bad}");
    }
}

#[test]
fn direct_input_offsets_require_zero_accounts_and_a_checked_length() {
    let source = "
        ldxdw r2, [r1+0]
        jne r2, 0, bad
        ldxdw r2, [r1+8]
        jlt r2, 2, bad
        ldxb r4, [r1+16]
        jeq r4, 0, finish
        jne r4, 2, bad
        ldxb r0, [r1+17]
        add64 r0, 7
        finish:
        exit
        bad:
        mov64 r0, 1
        exit";
    for version in [SBPFVersion::V0, SBPFVersion::V2, SBPFVersion::V3] {
        let (_, ir) = lift(source, version);
        let [zero, two] = ir.instruction_handlers.as_slice() else {
            panic!()
        };
        assert_eq!(zero.discriminator, [0]);
        assert_eq!(two.discriminator, [2]);
        assert_eq!(zero.effects.as_ref().unwrap().direct.arithmetic, 0);
        assert_eq!(two.effects.as_ref().unwrap().direct.by_mnemonic["add64"], 1);
        let display = render_pseudocode(&ir);
        assert!(display.contains("if accounts.length != 0"));
        assert!(display.contains("if instruction_data.length < 2"));
        assert!(display.contains("load8(instruction_data[0x1])"));
        for changed in [
            source.replace("jne r2, 0", "jne r2, 1"),
            source.replace("jne r2, 0", "jeq r2, 0"),
            source.replace("jlt r2, 2", "jne r2, 0"),
            source.replace("[r1+8]", "[r1+9]"),
            source.replace("[r1+16]", "[r1+17]"),
            source.replace("ldxdw r2, [r1+8]", "ldxw r2, [r1+8]"),
            source.replace("mov64 r0, 1", "ldxb r0, [r1+16]"),
            source.replace("ldxdw r2, [r1+8]", "stb [r1+16], 2\nldxdw r2, [r1+8]"),
        ] {
            let (_, ir) = lift(&changed, version);
            assert!(ir.instruction_handlers.is_empty(), "{version:?} {changed}");
        }
    }
}

#[test]
fn serialized_input_requires_matching_cursors_counts_and_length_words() {
    let counted = "
        mov64 r5, 0
        ldxdw r3, [r1+0]
        loop:
        jeq r3, r5, parsed
        add64 r1, 8
        add64 r5, 1
        ja loop
        parsed:
        ldxdw r2, [r1+8]
        jeq r2, 0, bad";
    let split = "
        ldxdw r3, [r1+0]
        jeq r3, 0, empty
        add64 r1, r3
        ldxdw r2, [r1+8]
        jne r2, 0, parsed
        ja bad
        empty:
        ldxdw r2, [r1+8]
        jeq r2, 0, bad
        parsed:";
    let checked = "
        jeq r1, 0, null
        ldxdw r3, [r1+0]
        mov64 r4, r1
        jeq r3, 0, end_of_accounts
        add64 r4, r3
        end_of_accounts:
        ldxdw r2, [r4+8]
        add64 r4, 16
        ja merged
        null:
        mov64 r4, 0
        jeq r1, 0, bad
        merged:
        mov64 r1, r4
        add64 r1, -16";
    let dispatch = |prefix: &str| {
        let (_, ir) = lift(
            &format!(
                "{prefix}
            ldxb r0, [r1+16]
            jne r0, 3, bad
            call function_act
            bad:
            exit
            function_act:
            exit"
            ),
            SBPFVersion::V0,
        );
        ir.instruction_handlers.len()
    };
    for prefix in [counted, split, checked] {
        assert_eq!(dispatch(prefix), 1, "{prefix}");
    }
    for bad in [
        counted.replace("mov64 r5, 0", "mov64 r5, 1"),
        counted.replace("add64 r5, 1", "add64 r5, 2"),
        split.replacen("ldxdw r2, [r1+8]", "ldxdw r2, [r1+16]", 1),
        split.replace("jeq r3, 0, empty", "jeq r3, 1, empty"),
        checked.replace("jeq r1, 0, bad", "jeq r3, 0, bad"),
    ] {
        assert_eq!(dispatch(&bad), 0, "{bad}");
    }
}

#[test]
fn decoded_enum_dispatch_follows_the_actual_variant_and_skips_error_returns() {
    // The successful tags are deliberately numbered differently on the wire.
    // Both logged arms share the same final branch and the same output store.
    let source = "
        ldxdw r3, [r2-8]
        mov64 r1, r10
        add64 r1, -16
        call function_unpack
        ldxw r3, [r10-16]
        jeq r3, 2, invalid
        jne r3, 1, alpha
        mov64 r1, 4114
        mov64 r2, 17
        syscall sol_log_
        mul64 r0, 3
        exit
        alpha:
        mov64 r1, 4096
        mov64 r2, 18
        syscall sol_log_
        add64 r0, 4
        exit
        invalid:
        mov64 r0, 1
        exit
        function_unpack:
        ldxb r4, [r2+0]
        jeq r4, 9, first
        jne r4, 44, bad
        mov64 r5, 0
        ja output
        first:
        mov64 r5, 1
        ja output
        bad:
        mov64 r5, 2
        output:
        stxw [r1+0], r5
        exit";
    let logs = b"Instruction: AlphaInstruction: Beta";
    let (low, _) = lift(source, SBPFVersion::V0);
    let ir = build_semantic_ir(&low, logs, 4096);
    let program = executable(source, SBPFVersion::V0);
    validation::validate_coverage(&analyze_executable(&program).unwrap(), &low, &ir).unwrap();
    let [a, b] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    assert_eq!(a.branch_pc, b.branch_pc);
    assert_eq!(ir.functions[0].handler_branch_pcs, [a.branch_pc]);
    assert!(ir.functions[1].instruction_handlers.is_empty());
    for (h, wire, name, op) in [(a, 9, "beta", "mul64"), (b, 44, "alpha", "add64")] {
        assert_eq!(h.dispatcher_pc, ir.entrypoint_pc);
        assert_eq!(h.basis, DispatchBasis::DecodedVariant);
        assert_eq!(h.target_name, name);
        assert_eq!(h.discriminator, [wire]);
        assert_eq!(h.effects.as_ref().unwrap().direct.by_mnemonic[op], 1);
        assert_eq!(h.effects.as_ref().unwrap().direct.syscalls, 1);
    }
    let variants = statements(&ir)
        .flat_map(|s| &s.annotations)
        .filter_map(|a| match a.operation {
            AnnotationKind::InstructionDecode { variant, .. } => variant,
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(variants, [1, 0]);
    for corruption in 0..4 {
        let mut changed = ir.clone();
        let decode = changed.functions[1]
            .blocks
            .iter_mut()
            .flat_map(|b| &mut b.statements)
            .flat_map(|s| &mut s.annotations)
            .find(|a| matches!(a.operation, AnnotationKind::InstructionDecode { .. }))
            .unwrap();
        let AnnotationKind::InstructionDecode {
            variant,
            match_block,
            dispatch_branch_pc,
            ..
        } = &mut decode.operation
        else {
            unreachable!()
        };
        match corruption {
            0 => *variant = Some(0),
            1 => *match_block = usize::MAX,
            2 => *dispatch_branch_pc = usize::MAX,
            _ => {
                decode.evidence.pop();
            }
        }
        assert!(validation::validate_coverage(
            &analyze_executable(&program).unwrap(),
            &low,
            &changed
        )
        .is_err());
    }
    let store = "stxw [r1+0], r5";
    for change in [
        source.replace("ldxw r3, [r10-16]", "ldxw r3, [r10-12]"),
        source.replace("ldxw r3, [r10-16]", "stw [r10-16], 1\nldxw r3, [r10-16]"),
        source.replace("mov64 r5, 0", "mov64 r5, 1"),
        source.replace(store, "stxw [r1+0], r5\nstb [r1+2], 0"),
        source.replace(store, "stxw [r1+0], r5\nstw [r1+0], 2"),
        source.replace(store, "stxw [r1+0], r5\ncall function_opaque") + "\nfunction_opaque:\nexit",
        source.replace(store, "mov32 r1, r1\nstxw [r1+0], r5"),
        source.replace(
            store,
            "
            stxdw [r10-8], r1
            jeq r3, 0, fetch
            stb [r10-5], 1
            fetch:
            ldxdw r1, [r10-8]
            stxw [r1+0], r5",
        ),
    ] {
        let (low, _) = lift(&change, SBPFVersion::V0);
        let ir = build_semantic_ir(&low, logs, 4096);
        assert!(
            ir.instruction_handlers
                .iter()
                .all(|h| h.basis != DispatchBasis::DecodedVariant),
            "{change}"
        );
    }
}

#[test]
fn v2_sign_extension_must_match_the_full_comparison_constant() {
    for (comparison, expected) in [
        ("jne r4, 134611713, end", Some(134611713u32)),
        ("jne r4, -2, end", Some(u32::MAX - 1)),
        ("mov32 r5, -2\njne r4, r5, end", None),
    ] {
        let (_, ir) = lift(
            &format!(
                "
            ldxdw r3, [r2-8]
            jlt r3, 4, end
            ldxw r4, [r2+0]
            mov32 r4, r4
            {comparison}
            call function_handler
            end:
            exit
            function_handler:
            exit"
            ),
            SBPFVersion::V2,
        );
        assert_eq!(
            ir.instruction_handlers
                .first()
                .map(|h| h.discriminator.clone()),
            expected.map(|v| v.to_le_bytes().to_vec()),
            "{comparison}"
        );
    }
}

#[test]
fn manual_frame_arguments_use_the_current_caller_frame_and_reject_partial_writes() {
    for (version, overwrite, expected) in [
        (SBPFVersion::V1, "", true),
        (SBPFVersion::V2, "", true),
        (SBPFVersion::V2, "jeq r4, 0, fetch\nstb [r10+10], 1", false),
    ] {
        let (_, ir) = lift(
            &format!(
                "
            add64 r10, -32
            ldxdw r3, [r2-8]
            stxdw [r10-8], r2
            mov64 r2, 0
            call function_dispatch
            add64 r10, 32
            exit
            function_dispatch:
            add64 r10, -16
            {overwrite}
            fetch:
            ldxdw r4, [r10+8]
            ldxb r4, [r4+0]
            jne r4, 4, done
            call function_handler
            done:
            add64 r10, 16
            exit
            function_handler:
            exit"
            ),
            version,
        );
        assert_eq!(
            !ir.instruction_handlers.is_empty(),
            expected,
            "{version:?} {overwrite}"
        );
    }
}

#[test]
fn arithmetic_equal_to_tag_size_is_not_necessarily_slice_setup() {
    for (setup, after, kind) in [
        ("add64 r2, 1\nadd64 r3, -1", "", HandlerTarget::Function),
        ("add64 r4, 1", "", HandlerTarget::InlineBlock),
        (
            "ldxdw r4, [r2+1]\nadd64 r4, 1",
            "",
            HandlerTarget::InlineBlock,
        ),
        ("add64 r3, 1", "", HandlerTarget::InlineBlock),
        ("", "lsh64 r0, 32", HandlerTarget::InlineBlock),
    ] {
        let (_, ir) = lift(
            &format!(
                "
            ldxdw r3, [r2-8]
            jeq r3, 0, invalid
            ldxb r6, [r2+0]
            jne r6, 0, invalid
            {setup}
            call function_helper
            {after}
            exit
            invalid:
            mov64 r0, 1
            exit
            function_helper:
            exit"
            ),
            SBPFVersion::V0,
        );
        let h = &ir.instruction_handlers[0];
        assert_eq!(h.target_kind, kind, "{setup} {after}");
        if kind == HandlerTarget::InlineBlock {
            assert_eq!(h.effects.as_ref().unwrap().direct.arithmetic, 1);
        }
    }
}

#[test]
fn conditional_work_after_a_call_stays_in_the_handler_scope() {
    let (_, ir) = lift(
        "
        ldxdw r3, [r2-8]
        ldxb r6, [r2+0]
        jeq r6, 4, first
        jne r6, 5, done
        call function_second
        ja done
        first:
        call function_check
        jne r0, 0, done
        mul64 r7, 12
        syscall sol_invoke_signed_c
        done:
        exit
        function_check:
        exit
        function_second:
        exit",
        SBPFVersion::V0,
    );
    let [first, second] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    assert_eq!(first.target_kind, HandlerTarget::InlineBlock);
    let effects = first.effects.as_ref().unwrap();
    assert_eq!(effects.direct.by_mnemonic["mul64"], 1);
    assert_eq!(effects.direct.cpi_calls, 1);
    assert_eq!(effects.reachable_function_count, 2);
    assert_eq!(second.target_kind, HandlerTarget::Function);
    assert_eq!(second.effects.as_ref().unwrap().reachable.cpi_calls, 0);
}

#[test]
fn only_a_single_remaining_byte_can_name_a_switch_default() {
    for (bound, expected) in [(3, vec![0, 1, 2]), (4, vec![0, 1])] {
        let (_, ir) = lift(
            &format!(
                "
            ldxdw r3, [r2-8]
            ldxb r4, [r2+0]
            jge r4, {bound}, invalid
            jeq r4, 0, first
            jne r4, 1, last
            mul64 r0, 2
            exit
            last:
            sub64 r0, 1
            exit
            first:
            add64 r0, 3
            exit
            invalid:
            exit"
            ),
            SBPFVersion::V0,
        );
        let mut tags = ir
            .instruction_handlers
            .iter()
            .map(|h| h.discriminator[0])
            .collect::<Vec<_>>();
        tags.sort();
        assert_eq!(tags, expected);
        if bound == 3 {
            let handler = ir
                .instruction_handlers
                .iter()
                .find(|h| h.discriminator == [2])
                .unwrap();
            assert_eq!(
                handler.effects.as_ref().unwrap().direct.by_mnemonic["sub64"],
                1
            );
            assert_eq!(handler.evidence.len(), 4);
        }
    }
}

#[test]
fn a_gap_in_a_sparse_switch_is_not_a_handler_for_invalid_input() {
    let (_, ir) = lift(
        "
        ldxdw r3, [r2-8]
        jeq r3, 0, invalid
        ldxb r4, [r2+0]
        jgt r4, 2, invalid
        jeq r4, 0, first
        jne r4, 2, invalid
        mul64 r0, 2
        exit
        first:
        add64 r0, 3
        exit
        invalid:
        mov64 r0, 1
        exit",
        SBPFVersion::V0,
    );
    let tags = ir
        .instruction_handlers
        .iter()
        .map(|h| h.discriminator[0])
        .collect::<Vec<_>>();
    assert_eq!(tags, [0, 2]);
}

#[test]
fn byte_switch_can_be_a_prefilter_for_a_full_interface_discriminator() {
    let (_, ir) = lift(
        "
        ldxdw r3, [r2-8]
        jlt r3, 8, invalid
        ldxb r4, [r2+0]
        jeq r4, 221, check_more
        jne r4, 250, invalid
        call function_other
        exit
        check_more:
        ldxb r5, [r2+1]
        jne r5, 233, invalid
        ldxh r5, [r2+2]
        jne r5, 11569, invalid
        ldxw r5, [r2+4]
        lddw r4, 0xc8dccab5
        jne r5, r4, invalid
        call function_update
        invalid:
        exit
        function_other:
        exit
        function_update:
        exit",
        SBPFVersion::V0,
    );
    let tags = ir
        .instruction_handlers
        .iter()
        .map(|h| h.discriminator.as_slice())
        .collect::<Vec<_>>();
    assert_eq!(tags, [&[250][..], &[221, 233, 49, 45, 181, 202, 220, 200]]);
}

#[test]
fn enum_formatter_requires_matching_bounds_slots_and_complete_name_tables() {
    let template = "
        ldxdw r3, [r2-8]
        ldxb r4, [r2+0]
        jge r4, 3, done
        stxb [r10-89], r4
        mov64 r1, r10
        add64 r1, -89
        stxdw [r10-16], r1
        lddw r1, 0x12345678
        stxdw [r10-8], r1
        mov64 r1, r10
        add64 r1, -16
        stxdw [r10-48], r1
        stdw [r10-40], 1
        mov64 r1, r10
        add64 r1, -88
        mov64 r2, r10
        add64 r2, -64
        call function_format
        ldxdw r1, [r10-80]
        ldxdw r2, [r10-72]
        syscall sol_log_
        ldxb r6, [r10-89]
        jeq r6, 0, first
        jne r6, 1, last
        call function_body
        exit
        first:
        call function_body
        exit
        last:
        add64 r0, 1
        done:
        exit
        function_body:
        exit
        function_format:
        stdw [r1+8], 0
        exit
        function_debug:
        mov64 r4, r2
        ldxb r1, [r1+0]
        lsh64 r1, 3
        mov64 r2, 4096
        add64 r2, r1
        ldxdw r2, [r2+0]
        mov64 r3, 4120
        add64 r3, r1
        ldxdw r3, [r3+0]
        mov64 r1, r4
        call function_write
        exit
        function_write:
        exit";
    let (low, _) = lift(template, SBPFVersion::V0);
    let formatter = low
        .functions
        .iter()
        .find(|f| f.name == "function_debug")
        .unwrap();
    let address = low.text_vm_address + 8 * formatter.start_pc as u64;
    let source = template.replace("0x12345678", &format!("{address:#x}"));
    let mut data = [4144u64, 4149, 4158, 5, 9, 4]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect::<Vec<_>>();
    data.extend_from_slice(b"FirstSecondTagLast");
    let (low, _) = lift(&source, SBPFVersion::V0);
    let ir = build_semantic_ir(&low, &data, 4096);
    let executable = executable(&source, SBPFVersion::V0);
    validation::validate_coverage(&analyze_executable(&executable).unwrap(), &low, &ir).unwrap();
    let mut handlers = ir.instruction_handlers.iter().collect::<Vec<_>>();
    handlers.sort_by_key(|h| &h.discriminator);
    assert_eq!(
        handlers
            .iter()
            .map(|h| h.target_name.as_str())
            .collect::<Vec<_>>(),
        ["first", "second_tag", "last"]
    );
    assert!(handlers
        .iter()
        .all(|h| h.basis == DispatchBasis::FormattedEnum));
    assert_eq!(handlers[0].target_pc, handlers[1].target_pc);
    assert_eq!(handlers[2].target_kind, HandlerTarget::InlineBlock);
    assert!(build_semantic_ir(&low, &data[..data.len() - 1], 4096)
        .instruction_handlers
        .is_empty());
    for bad in [
        source.replace("jge r4, 3", "jge r4, 4"),
        source.replace("ldxb r6, [r10-89]", "ldxb r6, [r10-90]"),
        source.replace("lsh64 r1, 3", "lsh64 r1, 2"),
        source.replace("ldxdw r1, [r10-80]", "ldxdw r1, [r10-72]"),
    ] {
        let (low, _) = lift(&bad, SBPFVersion::V0);
        assert!(build_semantic_ir(&low, &data, 4096)
            .instruction_handlers
            .is_empty());
    }
}

#[test]
fn interface_handlers_require_a_complete_signature_and_a_connected_processor() {
    // The SPL Token Group interface uses stable eight-byte identifiers.
    // The flag in the first output byte is a Result, not the tag.
    let mut logs = Vec::new();
    let mut arms = String::new();
    let mut checks = String::new();
    let mut encoder = String::new();
    for (id, (tag, name)) in [
        ([121u8, 113, 108, 39, 54, 51, 0, 4], "InitializeGroup"),
        ([108, 37, 171, 143, 248, 30, 18, 110], "UpdateGroupMaxSize"),
        (
            [161, 105, 88, 1, 237, 221, 216, 203],
            "UpdateGroupAuthority",
        ),
        ([152, 32, 222, 176, 223, 237, 116, 134], "InitializeMember"),
    ]
    .into_iter()
    .enumerate()
    {
        let msg = format!("TokenGroupInstruction: {name}");
        arms.push_str(&format!(
            "arm{id}:\nmov64 r1, {}\nmov64 r2, {}\nsyscall sol_log_\nadd64 r0, {id}\nexit\n",
            4096 + logs.len(),
            msg.len()
        ));
        logs.extend_from_slice(msg.as_bytes());
        checks.push_str(&format!(
            "lddw r4, {:#x}\njeq r3, r4, wire{id}\n",
            u64::from_le_bytes(tag)
        ));
        encoder.push_str(&format!(
            "wire{id}:\nstb [r1+1], {id}\nstb [r1+0], 0\nexit\n"
        ));
    }
    let program = format!(
        "
        ldxdw r3, [r2-8]
        mov64 r1, r10
        add64 r1, -16
        call function_unpack
        ldxb r2, [r10-16]
        jne r2, 0, invalid
        mov64 r5, r10
        add64 r5, -15
        call function_processor
        invalid:
        exit
        function_unpack:
        ldxdw r3, [r2+0]
        {checks}
        stb [r1+0], 1
        exit
        {encoder}
        function_processor:
        ldxb r1, [r5+0]
        jeq r1, 0, arm0
        jeq r1, 1, arm1
        jeq r1, 2, arm2
        jeq r1, 3, arm3
        exit
        {arms}"
    );
    let (low, _) = lift(&program, SBPFVersion::V0);
    let ir = build_semantic_ir(&low, &logs, 4096);
    let binary = executable(&program, SBPFVersion::V0);
    validation::validate_coverage(&analyze_executable(&binary).unwrap(), &low, &ir).unwrap();
    assert_eq!(ir.instruction_handlers.len(), 4);
    for h in &ir.instruction_handlers {
        assert_eq!(h.basis, DispatchBasis::SplInterface);
        assert_eq!(h.dispatcher_pc, ir.functions[2].start_pc);
        assert_eq!(h.effects.as_ref().unwrap().direct.arithmetic, 1);
    }
    for change in [
        program.replace("r5, -15", "r5, -14"),
        program.replace("0x4003336276c7179", "0x4003336276c7178"),
        program.replace("stb [r1+1], 1", "stb [r1+1], 3"),
        program
            .replace("jeq r1, 1, arm1", "jeq r1, 1, arm2")
            .replace("jeq r1, 2, arm2", "jeq r1, 2, arm1"),
        program.replace("jne r2, 0, invalid", "jeq r2, 0, invalid"),
    ] {
        assert_ne!(change, program);
        let (low, _) = lift(&change, SBPFVersion::V0);
        let ir = build_semantic_ir(&low, &logs, 4096);
        assert!(ir
            .instruction_handlers
            .iter()
            .all(|h| h.basis != DispatchBasis::SplInterface));
    }
    logs[24] = b'Z';
    let conflict = build_semantic_ir(&low, &logs, 4096);
    assert!(conflict
        .instruction_handlers
        .iter()
        .all(|h| h.basis != DispatchBasis::SplInterface));
}

#[test]
fn a_missing_handler_implementation_is_a_validation_error() {
    let source = "
        ldxdw r3, [r2-8]
        ldxb r4, [r2+0]
        jne r4, 2, end
        call function_body
        end:
        exit
        function_body:
        exit";
    let (mut low, _) = lift(source, SBPFVersion::V0);
    for instruction in low.functions[0]
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.instructions)
    {
        for op in [&mut instruction.operation, &mut instruction.raw_operation] {
            if let super::LowOperation::Call {
                target: super::low_ir::CallTarget::Function { pc, .. },
                ..
            } = op
            {
                *pc = usize::MAX;
            }
        }
    }
    let ir = build_semantic_ir(&low, &[], 0);
    assert!(ir.instruction_handlers[0].effects.is_none());
    let binary = executable(source, SBPFVersion::V0);
    assert!(
        validation::validate_coverage(&analyze_executable(&binary).unwrap(), &low, &ir).is_err()
    );
}

#[test]
fn an_untagged_entrypoint_still_shows_transfer_paths() {
    let source = format!(
        "call function_helper\nexit\nfunction_helper:\n{}",
        invoke_source(
            "c",
            TOKEN,
            "stb [r10-112], 3\nstdw [r10-111], 42",
            9,
            "mov64 r5, 0"
        )
    );
    let (_, ir) = lift(&source, SBPFVersion::V0);
    assert!(ir.instruction_handlers.is_empty());
    let effects = ir.entrypoint_effects.as_ref().unwrap();
    assert_eq!(effects.direct.cpi_calls, 0);
    assert_eq!(effects.reachable.token_transfers, 1);
    assert_eq!(effects.invocations[0].call_path.len(), 1);
    let text = render_pseudocode(&ir);
    assert!(text.contains("CPI site [") && text.contains("path 0 ->"));
}

#[test]
fn split_tag_requires_a_matching_slice_and_all_callers() {
    let source = "
        ldxdw r3, [r2-8]
        jeq r3, 0, empty
        ldxb r4, [r2+0]
        add64 r2, 1
        add64 r3, -1
        call function_route
        exit
        empty:
        exit
        function_route:
        and64 r4, 255
        jge r4, 3, invalid
        jeq r4, 0, first
        jeq r4, 1, second
        syscall sol_invoke_signed_c
        exit
        first:
        exit
        second:
        mul64 r0, 7
        exit
        invalid:
        mov64 r0, 1
        exit";
    let (low, ir) = lift(source, SBPFVersion::V0);
    assert_eq!(ir.instruction_handlers.len(), 3);
    let prefix = &low.functions[0].blocks[1].instructions;
    for (tag, h) in ir.instruction_handlers.iter().enumerate() {
        assert_eq!(h.discriminator, [tag as u8]);
        assert_eq!(h.dispatcher_pc, low.functions[1].start_pc);
        assert!(h.evidence.contains(&prefix[0].range()));
        assert!(h.evidence.contains(&prefix.last().unwrap().range()));
        let effects = h.effects.as_ref().unwrap();
        assert_eq!(effects.direct.cpi_calls, usize::from(tag == 2));
        assert_eq!(effects.direct.arithmetic, usize::from(tag == 1));
    }
    for changed in [
        source.replace("ldxb r4, [r2+0]", "ldxb r4, [r2+1]"),
        source.replace("add64 r2, 1", "add64 r2, 2"),
        source.replace("add64 r3, -1", "add64 r3, -2"),
        source.replace("jeq r3, 0", "jeq r3, 2"),
        source.replace("and64 r4, 255", "and64 r4, 15"),
        source.replace(
            "empty:\n        exit",
            "empty:\nmov64 r4, 1\ncall function_route\nexit",
        ),
        source.replace("ldxb r4, [r2+0]", "ldxb r4, [r2+0]\nadd64 r4, 1"),
    ] {
        let (_, ir) = lift(&changed, SBPFVersion::V0);
        assert!(ir.instruction_handlers.is_empty(), "{changed}");
    }
}

#[test]
fn split_tag_retains_the_wire_width_and_caller_length_guard() {
    let source = "
        ldxdw r3, [r2-8]
        jle r3, 3, empty
        ldxw r4, [r2+0]
        add64 r2, 4
        add64 r3, -4
        call function_route
        empty:
        exit
        function_route:
        mov32 r4, r4
        jne r4, -2, done
        add64 r0, 1
        done:
        exit";
    let (_, ir) = lift(source, SBPFVersion::V2);
    let [handler] = ir.instruction_handlers.as_slice() else {
        panic!()
    };
    assert_eq!(handler.discriminator, [254, 255, 255, 255]);
    assert_eq!(handler.effects.as_ref().unwrap().direct.arithmetic, 1);
    for changed in [
        source.replace("jle r3, 3", "jle r3, 2"),
        source
            .replace("mov32 r4, r4", "and64 r4, 255")
            .replace("jne r4, -2", "jne r4, 1"),
    ] {
        assert!(lift(&changed, SBPFVersion::V2)
            .1
            .instruction_handlers
            .is_empty());
    }
}
