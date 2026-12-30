//! Small programs with known data flow and visible control-flow boundaries.

use super::{lift, SBPFVersion};
use crate::reverse::decompiler::{
    navigation::{self, Graph},
    recognizers::{program_input_layouts, RecognizerContext},
};

fn listing(source: &str, version: SBPFVersion) -> (navigation::Program, String) {
    let (low, program) = lift(source, version);
    let context = RecognizerContext {
        program: &low,
        rodata_bytes: &[],
        rodata_vm_address: 0,
        input_layouts: &program_input_layouts(&low),
    };
    navigation::build(&context, &program)
}

#[test]
fn arithmetic_keeps_width_order_and_the_original_read() {
    let (_, code) = listing(
        "ldxdw r0, [r1+0]
         stxdw [r1+0], r0
         add64 r0, 1
         mul64 r0, 7
         sub64 r2, r3
         sub64 r0, r2
         exit",
        SBPFVersion::V0,
    );
    assert_eq!(code.matches("*(u64 *)(program_input)").count(), 2);
    assert!(
        code.contains("return (v0 + 1) * 7 - (arg2 - arg3);"),
        "{code}"
    );

    for (version, cast) in [(SBPFVersion::V0, "i32"), (SBPFVersion::V2, "u32")] {
        let (_, code) = listing("mov64 r0, r1\nadd32 r0, 2\nexit", version);
        assert!(
            code.contains(&format!("return ({cast})(program_input + 2);")),
            "{code}"
        );
    }
}

#[test]
fn branches_keep_signedness_and_bit_tests_when_inverted() {
    let (_, code) = listing(
        "jslt32 r1, -1, negative
         jset32 r2, 4, set
         mov64 r0, 0
         exit
         set:
         mov64 r0, 1
         exit
         negative:
         mov64 r0, 2
         exit",
        SBPFVersion::V3,
    );
    assert!(code.contains("if ((i32)program_input < -1)"), "{code}");
    assert!(code.contains("if (((u32)arg2 & 4) != 0)"), "{code}");
    for n in 0..=2 {
        assert_eq!(code.matches(&format!("return {n};")).count(), 1, "{code}");
    }
    assert!(!code.contains("goto "));
}

#[test]
fn loop_carried_values_are_copied_in_parallel() {
    let (_, code) = listing(
        "entrypoint:
         mov64 r4, r1
         mov64 r1, r2
         mov64 r2, r4
         add64 r3, -1
         jne r3, 0, entrypoint
         mov64 r0, r1
         exit",
        SBPFVersion::V0,
    );
    assert!(
        code.contains("(v0_1, v0_2, v0_3) = (program_input, arg2, arg3);"),
        "{code}"
    );
    assert!(code.contains("while (v0_3 - 1 != 0)"), "{code}");
    assert!(
        code.contains("(v0_1, v0_2, v0_3) = (v0_2, v0_1, v0_3 - 1);"),
        "{code}"
    );
    assert!(code.contains("return v0_2;"));
}

#[test]
fn opaque_operations_are_visible_and_traps_are_evaluated_once() {
    let (_, code) = listing(".fill 1, 0xff\nexit", SBPFVersion::V0);
    assert!(code.contains("unknown_op(0xff,"));
    let (_, code) = listing(
        "mov64 r0, 9\nmov64 r7, 0\nudiv64 r0, r7\nexit",
        SBPFVersion::V2,
    );
    assert_eq!(code.matches("9 / 0").count(), 1, "{code}");
    assert!(code.contains("return v2;"));
    let (_, code) = listing("ldxdw r2, [r1+8]\ncallx r2\nexit", SBPFVersion::V3);
    assert!(
        code.contains("call_indirect(v0, program_input, v0, arg3, arg4, arg5)"),
        "{code}"
    );
    let (_, code) = listing("syscall 123456\nexit", SBPFVersion::V2);
    assert!(code.contains("unknown_syscall("));
}

#[test]
fn nested_expressions_get_local_names_before_they_explode() {
    let mut source = String::from("mov64 r0, r1\n");
    source.push_str(&"add64 r0, r0\n".repeat(128));
    source.push_str("exit");
    let (_, code) = listing(&source, SBPFVersion::V0);
    assert!(code.lines().all(|line| line.len() < 160), "{code}");
    assert!(!code.contains("unknown()"));
    assert!(code.contains("return v"));
}

#[test]
fn recursion_is_an_edge_and_search_uses_one_shortest_path() {
    let (program, code) = listing(
        "call function_outer
         call function_inner
         exit
         function_outer:
         call function_inner
         exit
         function_inner:
         syscall sol_log_compute_units_
         call function_outer
         exit",
        SBPFVersion::V0,
    );
    let graph = Graph::new(&program).unwrap();
    let entry = graph.root(None, None).unwrap();
    let walk = graph.walk(entry, 100);
    let tree = graph.tree(&walk);
    assert_eq!(tree.matches("pseudocode.c:").count(), 3, "{tree}");
    assert_eq!(tree.matches("shared or recursive").count(), 2);
    let dot = graph.dot(Some(&walk));
    assert!(dot.contains("f3 -> f5") && dot.contains("f5 -> f3"));
    let path = graph
        .search(&code, Some(&walk), "LOG_COMPUTE", true)
        .unwrap();
    assert!(path.contains("f0 -> f5") && !path.contains("f3"), "{path}");
    assert!(path.contains("LOG_COMPUTE"));
    let line = code
        .lines()
        .position(|s| s.contains("sol_log_compute_units_("))
        .unwrap()
        + 1;
    assert!(
        path.contains(&format!("\\npseudocode.c:{line}\"")),
        "{path}"
    );
    let root_only = graph.walk(entry, 0);
    assert!(graph
        .search(&code, Some(&root_only), "LOG_COMPUTE", false)
        .is_err());
    assert!(!graph.dot(Some(&root_only)).contains(" -> "));
    assert!(graph.code("unrelated", &walk).is_err());
    let reverse = graph.reverse_function(5, false);
    assert!(reverse.contains("Direct call sites (2)"));
    assert!(reverse.contains("entrypoint --1-->") && !reverse.contains("--3-->"));
    let dot = graph.reverse_function(5, true);
    assert!(dot.contains("f0 -> f5") && !dot.contains("f3"), "{dot}");
}

#[test]
fn reverse_paths_separate_inline_arms_and_share_their_continuation() {
    let (mut program, _) = listing(
        "ldxdw r3, [r2-8]
         ldxb r6, [r2+0]
         jeq r6, 1, arithmetic
         jne r6, 2, end
         callx r5
         ja cleanup
         arithmetic:
         add64 r0, 9
         cleanup:
         callx r4
         call function_cleanup
         end:
         exit
         function_cleanup:
         call function_shared
         call function_shared
         exit
         function_shared:
         callx r2
         call function_cleanup
         exit",
        SBPFVersion::V0,
    );
    let graph = Graph::new(&program).unwrap();
    let functions = &graph.reverse.functions;
    assert_eq!(functions[&0].inline_handler_indices, [0, 1]);
    assert!(functions[&0].handler_indices.is_empty());
    assert_eq!(functions[&10].handler_indices, [0, 1]);
    assert_eq!(functions[&13].handler_indices, [0, 1]);
    // The two calls to the same helper are different incoming instructions.
    assert_eq!(functions[&13].callers.len(), 2);
    assert_eq!(functions[&13].callers[0].call_pc, 10);
    assert_eq!(functions[&13].callers[1].call_pc, 11);
    let sites = &graph.reverse.unresolved_calls;
    assert_eq!(sites[&4].handler_indices, [1]);
    assert_eq!(sites[&7].handler_indices, [0, 1]);
    assert_eq!(sites[&13].handler_indices, [0, 1]);
    assert_eq!(sites[&13].function_pc, 13);
    let private = graph.unresolved_site(4, true, None).unwrap();
    assert!(private.contains("h1 -> unresolved_4") && !private.contains("h0"));
    let shared = graph.unresolved_site(7, true, None).unwrap();
    assert!(shared.contains("h0 -> unresolved_7") && shared.contains("h1 -> unresolved_7"));
    let paths = graph.unresolved_site(13, true, None).unwrap();
    assert!(paths.contains("h0 -> f10") && paths.contains("h1 -> f10"));
    assert_eq!(paths.matches("f10 -> f13").count(), 1);
    assert!(!paths.contains("f13 -> f10"));
    assert!(paths.contains("f13 -> unresolved_13 [style=dotted]"));
    let filtered = graph.unresolved_list(Some("#0"), true).unwrap();
    assert!(filtered.contains("unresolved_7") && filtered.contains("unresolved_13"));
    assert!(!filtered.contains("unresolved_4") && !filtered.contains("h1"));
    let inline = program.handlers[0].inline.as_mut().unwrap();
    inline.unresolved_call_pcs.push(13);
    assert!(Graph::new(&program).is_err());
}

#[test]
fn reverse_paths_keep_distinct_tags_for_the_same_implementation() {
    let (mut program, _) = listing(
        "ldxdw r3, [r2-8]
         ldxb r6, [r2+0]
         jeq r6, 1, first
         jne r6, 2, end
         call function_second
         exit
         first:
         call function_first
         end:
         exit
         function_first:
         callx r4
         exit
         function_second:
         mov64 r0, 1
         exit",
        SBPFVersion::V0,
    );
    assert_eq!(program.handlers.len(), 2);
    let target = program.handlers[0].target_pc;
    assert_eq!(target, 8);
    program.handlers[1].target_pc = target;
    program.handlers[1].name = program.handlers[0].name.clone();
    program.functions[0].body.calls[0].target_pc = target;
    let graph = Graph::new(&program).unwrap();
    assert!(graph.root(Some(&program.handlers[0].name), None).is_err());
    assert_eq!(graph.reverse.functions[&target].handler_indices, [0, 1]);
    assert_eq!(graph.reverse.unresolved_calls[&8].handler_indices, [0, 1]);
    let trace = graph.unresolved_site(8, false, None).unwrap();
    assert!(trace.contains("#0") && trace.contains("#1"));
    assert!(trace.contains("0x01") && trace.contains("0x02"));
    assert!(trace.contains("--8--> ?"));
    let dot = graph.reverse_function(target, true);
    assert!(dot.contains("h0 -> f8") && dot.contains("h1 -> f8"));
    assert!(!graph.reverse.functions[&10].from_entrypoint);
    assert!(graph.reverse.functions[&10].handler_indices.is_empty());
}

#[test]
fn switch_only_combines_independent_comparisons_of_the_same_prefix() {
    let source = "
        ldxdw r3, [r2-8]
        jlt r3, 2, invalid
        ldxh r4, [r2+0]
        jeq r4, 513, first
        ldxh r4, [r2+0]
        jeq r4, 514, second
        ldxh r4, [r2+0]
        jeq r4, 515, third
        invalid:
        mov64 r0, 9
        exit
        first:
        mov64 r0, 11
        exit
        second:
        mov64 r0, 12
        exit
        third:
        mov64 r0, 13
        exit";
    let (program, code) = listing(source, SBPFVersion::V0);
    let graph = Graph::new(&program).unwrap();
    let entry = graph.walk(graph.root(None, None).unwrap(), 0);
    let body = graph.code(&code, &entry).unwrap();
    assert!(
        body.contains("switch (read_u16(instruction_data, 0))"),
        "{body}"
    );
    assert_eq!(body.matches("read_u16(").count(), 1);
    assert_eq!(body.matches("case ").count(), 3);
    assert!(body.contains("case 0x201:") && body.contains("wire 0x0102"));
    assert!(body.contains("default:") && body.contains("return 9;"));
    for n in 11..=13 {
        assert_eq!(body.matches(&format!("return {n};")).count(), 1, "{body}");
    }
    for different in [
        source.replace("jeq r4, 514", "stb [r2+0], 5\n        jeq r4, 514"),
        source.replace("mov64 r0, 12", "mov64 r0, r4"),
        source.replace("jeq r4, 514", "jeq r4, 513"),
    ] {
        let (_, code) = listing(&different, SBPFVersion::V0);
        assert!(!code.contains("switch ("), "{code}");
    }
}

#[test]
fn only_pure_join_assignments_become_comparisons_or_short_conditionals() {
    let source = "
        mov64 r0, 0
        jeq r1, 7, done
        mov64 r0, 1
        done:
        lsh64 r0, 33
        exit";
    let (_, code) = listing(source, SBPFVersion::V0);
    assert!(code.contains("result_3 = (program_input != 7);"), "{code}");
    assert!(code.contains("return result_3 << 33;"), "{code}");
    let (_, code) = listing(&source.replace("r0, 1", "r0, 5"), SBPFVersion::V0);
    assert!(
        code.contains("result_3 = program_input == 7 ? 0 : 5;"),
        "{code}"
    );
    let (_, code) = listing(
        &source.replace("mov64 r0, 1", "stb [r1+0], 4\n        mov64 r0, 1"),
        SBPFVersion::V0,
    );
    assert!(
        code.contains("if (program_input == 7)") && code.contains("*(u8 *)(program_input) = 4;"),
        "{code}"
    );
    assert!(!code.contains(" ? "));
}
