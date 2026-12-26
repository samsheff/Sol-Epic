# Immediate tracking

Run [`reverse`](../cli/reverse.md) with `--mode disass` or `--mode both`.
Two views help distinguish a numeric constant from a potential data pointer.

## Byte previews

`disassembly.out` and `cfg.dot` can show escaped bytes after an instruction.
A preview reads up to 50 bytes within the loaded read-only region. A positive
immediate in a following `mov64` or `mov32` can shorten it. That instruction
might be unrelated. Confirm a string using a consumer such as `sol_log_`
and its actual length argument.

The tracker follows immediate moves, 64-bit copies and V2 `hor64` within a
basic block. A load through a tracked register uses its original value plus
the signed byte offset. The tracker resets at block boundaries and discards
caller-clobbered values on calls. V2 supports address construction through
`mov32` and `hor64`. V0, V1, V3 and V4 support two-slot `lddw`.

## Candidate ranges

`immediate_data_table.out` lists in-range `lddw` values in address order.
The relative offset is the VM address minus the base of the **loaded
read-only region**. Depending on the ELF and version, this region can include
text and padding, and the base can be zero. The offset is suitable for indexing
the loader's read-only bytes. Reading the same offset from the raw ELF can give
different bytes.

For the addition checker the region starts at `0x100000120`. The table includes

```text
0x1000043e0 (+ 0x42c0): b"You win!"
0x1000043e8 (+ 0x42c8): b"You lose! + "
0x1000043f4 (+ 0x42d4): b"Not enough data. Need two u32 values.src/entrypoint.rs"
```

A range ends at the next registered address or the end of the region.
Consequently a row may contain multiple adjacent literals or only part of a
value. For example, the second row contains more than the nine bytes that the
program logs. V2 can have byte previews while its `lddw` table is empty.

The [semantic decompiler](../cli/decompile.md) keeps numeric constants
numeric, even if they fall inside this range. It resolves actual memory reads
and uses bounded data for logs and CPI instruction decoding. The display
ranges never limit those reads.
