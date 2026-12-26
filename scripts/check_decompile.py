#!/usr/bin/env python3
"""Independently check Sol-Azy's v2 JSON against Solana's llvm-objdump."""

import argparse
import json
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# In strict ELFs the call immediate contains the syscall ID directly.
INVOKE = {2720767109: "sol_invoke_signed_c", 3611594898: "sol_invoke_signed_rust"}
BRANCH = {
    "jeq": "equal",
    "jne": "not_equal",
    "jgt": "greater_than",
    "jge": "greater_or_equal",
    "jlt": "less_than",
    "jle": "less_or_equal",
    "jsgt": "signed_greater_than",
    "jsge": "signed_greater_or_equal",
    "jslt": "signed_less_than",
    "jsle": "signed_less_or_equal",
    "jset": "bit_set",
}
LINE = re.compile(r"^[ \t]*([0-9a-f]+):[ \t]+((?:[0-9a-f]{2}[ \t]+){8,16})(\S+)", re.MULTILINE)
ALU = {
    "add": "add",
    "sub": "subtract",
    "mul": "multiply",
    "lmul": "multiply",
    "uhmul": "unsigned_multiply_high",
    "shmul": "signed_multiply_high",
    "div": "divide",
    "udiv": "divide",
    "sdiv": "signed_divide",
    "mod": "modulo",
    "urem": "modulo",
    "srem": "signed_modulo",
    "and": "bit_and",
    "or": "bit_or",
    "hor": "high_or",
    "xor": "bit_xor",
    "lsh": "shift_left",
    "rsh": "shift_right",
    "arsh": "arithmetic_shift_right",
    "neg": "negate",
    "be": "byte_swap",
    "le": "little_endian",
}
REGION = 1 << 32
TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
SYSTEM = "11111111111111111111111111111111"


def require(valid, message):
    if not valid:
        raise ValueError(message)


def syscall_id(name):
    """Solana uses seed-zero Murmur3 (x86_32) for legacy call relocations."""
    data = name.encode()
    mask = 0xFFFFFFFF
    h = 0
    for start in range(0, len(data), 4):
        word = data[start : start + 4]
        k = int.from_bytes(word, "little") * 0xCC9E2D51 & mask
        h ^= ((k << 15) | (k >> 17)) * 0x1B873593 & mask
        if len(word) == 4:
            h = (((h << 13) | (h >> 19)) * 5 + 0xE6546B64) & mask
    h ^= len(data)
    h = (h ^ (h >> 16)) * 0x85EBCA6B & mask
    h = (h ^ (h >> 13)) * 0xC2B2AE35 & mask
    return h ^ (h >> 16)


def relocations(elf):
    """Read ELF64 REL entries. LLVM labels type 8 'Unknown' for EM_BPF."""
    (table,) = struct.unpack_from("<Q", elf, 40)
    stride, count = struct.unpack_from("<HH", elf, 58)
    # sh_type, sh_offset, sh_size, sh_link
    sections = [struct.unpack_from("<I16xQQI", elf, table + i * stride + 4) for i in range(count)]
    for kind, start, size, link in sections:
        if kind != 9 or sections[link][0] != 11:  # SHT_REL linked to SHT_DYNSYM
            continue
        _, symbols, _, strings = sections[link]
        _, names, length, _ = sections[strings]
        for address, info in struct.iter_unpack("<QQ", elf[start : start + size]):
            index, kind = divmod(info, REGION)
            name, flags, value = struct.unpack_from("<IB3xQ", elf, symbols + 24 * index)
            end = elf.index(b"\0", names + name, names + length)
            yield address, kind, elf[names + name : end].decode(), flags & 15, value


def relocate(text, base, elf):
    """Return the call relocations and apply address relocations in .text."""
    calls = {}
    for addr, kind, name, symbol_type, value in relocations(elf):
        offset = addr - base
        if not 0 <= offset < len(text):
            continue
        if kind == 10:  # R_BPF_64_32
            if symbol_type == 2 and value:
                calls[offset] = (None, (value - base) // 8)
            else:
                calls[offset] = (name, None)
            continue
        # These two immediates belong to one lddw, or to mov32 and
        # hor64 in v2. LLVM prints the address before the loader maps it.
        low, high = struct.unpack_from("<I4xI", text, offset + 4)
        if kind == 8:  # R_BPF_64_RELATIVE
            address = (high << 32) | low
        elif kind == 1:  # R_BPF_64_64
            address = value + low
        else:
            raise ValueError(f"unsupported relocation {kind} at {addr}")
        if address < REGION:
            address += REGION
        struct.pack_into("<I", text, offset + 4, address & 0xFFFFFFFF)
        struct.pack_into("<I", text, offset + 12, address >> 32)
    return calls


def disassembly(tool, elf, ir):
    # Older EM_BPF files otherwise get the generic Linux eBPF formatter.
    binary = elf.read_bytes()
    header = binary[:64]
    require(header[:6] == b"\x7fELF\x02\x01", "expected a little-endian ELF64 program")
    entry, version = struct.unpack_from("<Q16xI", header, 24)
    require(ir["sbpf_version"] == f"V{version}", "wrong sBPF version")
    cpu = []
    if header[18:20] == b"\xf7\0":
        cpu = ["--triple=sbf-solana-solana", "--mcpu=generic"]
    listing = subprocess.check_output(
        [tool, *cpu, "-h", "-d", "-z", "--section=.text", str(elf.resolve())], text=True
    )
    section = re.search(r"^\s*\d+\s+\.text\s+([0-9a-f]+)\s+([0-9a-f]+)", listing, re.MULTILINE)
    require(section, "no LLVM .text section, use llvm-objdump from Solana platform-tools")
    size, base = (int(n, 16) for n in section.groups())
    require(ir["text_vm_address"] == (base if version >= 3 else base + REGION), "text address")
    require(base + 8 * ir["entrypoint_pc"] == entry, "entrypoint PC")
    text = bytearray()
    instructions = []
    for line in LINE.finditer(listing):
        addr, octets, mnemonic = line.groups()
        raw = bytes.fromhex(octets)
        require(int(addr, 16) == base + len(text), f"LLVM gap at {addr}")
        require(len(raw) == (16 if mnemonic == "lddw" else 8), f"LLVM size at {addr}")
        instructions.append((len(text), len(raw), mnemonic))
        text.extend(raw)
    require(size == len(text) > 0, f"LLVM decoded {len(text)} of {size} bytes")
    calls = {} if version >= 3 else relocate(text, base, binary)
    for offset, length, mnemonic in instructions:
        symbol, target = calls.get(offset, (None, None))
        yield offset // 8, text[offset : offset + length], mnemonic, symbol, target


@dataclass
class Counts:
    by_mnemonic: Counter = field(default_factory=Counter)
    by_syscall: Counter = field(default_factory=Counter)
    arithmetic: int = 0
    calls: dict = field(default_factory=dict)
    indirect: list = field(default_factory=list)
    invokes: dict = field(default_factory=dict)
    requests: dict = field(default_factory=dict)

    def add(self, other):
        self.by_mnemonic.update(other.by_mnemonic)
        self.by_syscall.update(other.by_syscall)
        self.arithmetic += other.arithmetic
        self.calls.update(other.calls)
        self.indirect.extend(other.indirect)
        self.invokes.update(other.invokes)
        self.requests.update(other.requests)

    def totals(self):
        m = self.by_mnemonic
        actions = Counter(
            (s.get("action") or {}).get("kind")
            for sites in (self.invokes, self.requests)
            for s in sites.values()
        )
        return {
            "instructions": sum(m.values()),
            "by_mnemonic": dict(m),
            "by_syscall": dict(self.by_syscall),
            "arithmetic": self.arithmetic,
            "assignments": m["lddw"] + m["mov32"] + m["mov64"],
            "loads": sum(n for op, n in m.items() if op.startswith("ldx")),
            "stores": sum(n for op, n in m.items() if op.startswith("st")),
            "branches": sum(n for op, n in m.items() if op.startswith("j") and op != "ja"),
            "jumps": m["ja"],
            "returns": m["exit"],
            "calls": m["call"] + m["callx"],
            "unresolved_calls": len(self.indirect),
            "syscalls": m["syscall"],
            "cpi_calls": len(self.invokes),
            "token_transfers": actions["token_transfer"],
            "system_transfers": actions["system_transfer"],
            "unknown": 0,
            "unknown_syscalls": sum(n for op, n in self.by_syscall.items() if op.startswith("unknown_")),
        }

    def check(self, counts, scope):
        for key, value in self.totals().items():
            require(counts[key] == value, f"{scope} {key} mismatch, expected {value}, got {counts[key]}")


def check_transfer(payload, where, direct):
    action = payload.get("action")
    if not action:
        return
    program = payload["program_id"]
    if action["kind"] == "system_transfer":
        require(program == SYSTEM, f"{where} system program")
        tag, length, roles = 2, 12, ["source", "destination"]
    else:
        require(
            action["kind"] == "token_transfer" and program in (TOKEN, TOKEN_2022), f"{where} token program"
        )
        variant = action["variant"]
        tag, length = {
            "transfer": (3, 9),
            "transfer_checked": (12, 10),
            "transfer_checked_with_fee": (26, 19),
        }[variant]
        roles = ["source", "destination", "authority"]
        if tag != 3:
            roles.insert(1, "mint")
        else:
            require(action["decimals"] is None, f"{where} unchecked transfer decimals")
        if tag == 26:
            require(program == TOKEN_2022, f"{where} fee transfer program")
        else:
            require(action["fee"] is None, f"{where} unexpected fee")
        decimals = action["decimals"] or {}
        if decimals.get("kind") == "constant":
            require(0 <= decimals["value"] < 256, f"{where} decimals outside byte range")
    previous = -1
    for account in action["accounts"]:
        index = account["index"]
        require(previous < index < len(roles) and account["role"] == roles[index], f"{where} account role")
        previous = index
    if direct:
        size = payload["data_length"]
        require(
            payload["data_tag"] == tag
            and size["kind"] == "constant"
            and size["value"] == length
            and payload["data"]
            and payload["evidence"],
            f"{where} transfer encoding",
        )
        count = payload["account_count"] or {}
        if count.get("kind") == "constant":
            require(count["value"] >= len(roles), f"{where} insufficient transfer metas")


def check_syscall(symbol, op, where):
    """Check that a typed syscall retained its meaning in the semantic view."""
    kind = op["kind"]
    if symbol in INVOKE.values():
        expected = "invoke"
    elif symbol in ("abort", "sol_panic_"):
        expected = "terminate"
    elif symbol.startswith("sol_log_"):
        expected = "log"
    elif symbol.startswith("sol_mem"):
        expected = "memory_operation"
    elif symbol in ("sol_set_return_data", "sol_get_return_data"):
        expected = symbol.removeprefix("sol_")
    elif symbol in ("sol_sha256", "sol_sha512", "sol_blake3", "sol_poseidon", "sol_keccak256"):
        require(op.get("algorithm") == symbol[4:], f"{where} hash algorithm")
        expected = "hash"
    elif symbol in ("sol_create_program_address", "sol_try_find_program_address"):
        bump = symbol == "sol_try_find_program_address"
        require(op.get("find_bump") is bump and bool(op.get("bump_destination")) == bump, f"{where} PDA")
        expected = "derive_program_address"
    elif symbol.endswith("_sysvar") or symbol == "sol_get_last_restart_slot":
        name = symbol.removeprefix("sol_get_").removesuffix("_sysvar")
        output = 1 if symbol == "sol_get_sysvar" else 0
        require(
            op.get("name") == name and op["destination"] == op["arguments"][output],
            f"{where} sysvar output",
        )
        expected = "read_sysvar"
    else:
        expected = "syscall"
    require(kind == expected, f"{where} expected {expected}")
    if kind in ("invoke", "terminate", "log", "memory_operation", "syscall"):
        name = "unknown_syscall" if symbol.startswith("unknown_") else symbol
        require(op["name"] == name, f"{where} expected {name}")


def check_instruction(decoded, statement, ir, counts, root):
    pc, raw, mnemonic, symbol, target = decoded
    version = ir["sbpf_version"]
    opcode, regs, offset, immediate = struct.unpack_from("<BBhi", raw)
    src, dst = regs >> 4, regs & 15
    op = statement["operation"]
    kind = op["kind"]
    where = f"pc {pc}, LLVM {mnemonic}, IR {statement['assembly']} ({kind})"
    start = ir["text_vm_address"] + 8 * pc
    require((statement["pc"], statement["opcode"]) == (pc, opcode), f"{where} slot or opcode")
    require(statement["evidence"] == [{"start": start, "end": start + len(raw)}], f"{where} range")
    source = f"r{src}" if opcode & 8 else str(immediate)
    assembly = statement["assembly"].rstrip()
    if mnemonic == "call" and (symbol or (version in ("V3", "V4") and src == 0)):
        mnemonic = "syscall"
        key = syscall_id(symbol) if symbol else immediate & 0xFFFFFFFF
        require(statement.get("syscall_hash") == key, f"{where} syscall ID")
        if op.get("name") == "unknown_syscall" and key not in INVOKE:
            require(assembly == f"syscall {key if key < 2**31 else key - REGION}", where)
            symbol = f"unknown_{key:#010x}"
        else:
            symbol = symbol or INVOKE.get(key) or assembly.split()[1]
            require(
                assembly == f"syscall {symbol}" and syscall_id(symbol) == key, f"{where} expected {symbol}"
            )
        check_syscall(symbol, op, where)
        counts.by_syscall[symbol] += 1
        if key in INVOKE:
            seeds = op["signer_seed_count"]
            signed = (seeds["value"] != 0) if seeds["kind"] == "constant" else None
            require(
                op["signed"] is signed and (op["signer_seeds"] is None) == (signed is False),
                f"{where} signer seeds",
            )
            payload = op.get("decoded") or {}
            check_transfer(payload, where, direct=True)
            counts.invokes[pc] = {
                "pc": pc,
                "syscall": symbol,
                "context_function_pc": root,
                "signed": op["signed"],
                "action": payload.get("action"),
                "program_id": payload.get("program_id"),
                "confidence": payload.get("confidence", statement["confidence"]),
                "call_path": [],
            }
    elif mnemonic == "call":
        target = pc + 1 + immediate if target is None else target
        require(kind == "call" and op["target"].get("pc") == target, f"{where} expected target {target}")
        require(assembly == "call " + op["target"]["name"], where)
        counts.calls[pc] = target
        for annotation in statement.get("annotations", []):
            if annotation["operation"]["kind"] == "cpi_request":
                request = annotation["operation"]["request"]
                check_transfer(request, where, direct=False)
                require(
                    request["call_path"][0] == {"pc": pc, "target_pc": target}
                    and request["context_function_pc"] == root,
                    f"{where} request path",
                )
                counts.requests[pc] = request
    elif mnemonic == "callx":
        reg = {"V2": src, "V3": dst, "V4": dst}.get(version, immediate)
        require(kind == "call" and op["target"]["register"] == reg, f"{where} indirect register")
        require(assembly == f"callx r{reg}" and op["target_value"], where)
        counts.indirect.append(pc)
    elif mnemonic == "exit":
        require(kind == "return" and assembly == "exit", where)
    elif mnemonic == "ja":
        require(kind == "jump" and op["target"] == pc + 1 + offset, where)
    elif mnemonic.startswith("j"):
        require(kind == "branch" and op["taken"] == pc + 1 + offset and op["fallthrough"] == pc + 1, where)
        require(assembly.startswith(f"{mnemonic} r{dst}, {source}, "), where)
        condition = op["condition"]
        require(condition["width"] == (32 if mnemonic.endswith("32") else 64), f"{where} branch width")
        require(condition["operator"] == BRANCH[mnemonic.removesuffix("32")], f"{where} predicate")
        if not opcode & 8:
            require(condition["right"]["value"] == immediate % (1 << 64), f"{where} branch constant")
    elif mnemonic.startswith(("ldx", "st")):
        load = mnemonic.startswith("ldx")
        size = mnemonic[3 if load or mnemonic.startswith("stx") else 2 :]
        require(op["width"] == {"b": "u8", "h": "u16", "w": "u32", "dw": "u64"}[size], where)
        if load:
            require(kind == "load" and op["destination"] == dst, where)
            require(assembly == f"{mnemonic} r{dst}, [r{src}{offset:+#x}]", where)
        else:
            value = f"r{src}" if mnemonic.startswith("stx") else str(immediate)
            require(kind == "store" and assembly == f"{mnemonic} [r{dst}{offset:+#x}], {value}", where)
            if not mnemonic.startswith("stx"):
                bits = int(op["width"][1:])
                require(op["value"]["value"] == immediate % (1 << bits), f"{where} stored constant")
    elif mnemonic in ("lddw", "mov32", "mov64"):
        require(kind == "assign" and op["destination"] == dst, where)
        if mnemonic == "lddw":
            low, high = struct.unpack_from("<I4xI", raw, 4)
            value = (high << 32) | low
            require(op["value"]["value"] == value, f"{where} loaded constant")
            source = hex(value)
        elif not opcode & 8:
            require(
                op["value"]["value"] == immediate % (1 << int(mnemonic[-2:])), f"{where} moved constant"
            )
        require(assembly == f"{mnemonic} r{dst}, {source}", where)
    else:
        operator = mnemonic[:-2]
        require(operator in ALU, f"{where} unsupported LLVM instruction")
        require(
            kind == "arithmetic"
            and op["destination"] == dst
            and op["operator"] == ALU[operator]
            and op["width"] == int(mnemonic[-2:]),
            where,
        )
        operands = op["operands"]
        unary = operator in ("neg", "be", "le")
        require(len(operands) == (1 if unary else 2), f"{where} operand count")
        expected = f"{mnemonic} r{dst}" + ("" if unary else f", {source}")
        require(assembly == expected, f"{where} expected {expected}")
        if version == "V2" and operator == "sub" and not opcode & 8:
            operands = operands[::-1]
        require(operands[0] == {"kind": "register", "register": dst}, f"{where} destination operand")
        if not unary:
            if opcode & 8:
                require(operands[1] == {"kind": "register", "register": src}, f"{where} source operand")
            else:
                unsigned = mnemonic in ("hor64", "uhmul64", "udiv64", "urem64")
                value = immediate % (1 << (32 if unsigned else 64))
                require(
                    operands[1]["kind"] == "constant" and operands[1]["value"] == value,
                    f"{where} immediate",
                )
        counts.arithmetic += 1
    require(statement["assembly"].split()[0] == mnemonic, f"{where} mnemonic")
    counts.by_mnemonic[mnemonic] += 1


def successors(statement):
    op = statement["operation"]
    if op["kind"] == "branch":
        return {op["taken"], op["fallthrough"]}
    if op["kind"] == "jump":
        return {op["target"]}
    if op["kind"] in ("return", "terminate"):
        return set()
    return {statement["pc"] + (2 if statement["assembly"].startswith("lddw ") else 1)}


def check_effects(root, effects, functions, direct):
    direct.check(effects["direct"], f"direct at {root}")
    reached, todo, total = {}, [root], Counts()
    while todo:
        pc = todo.pop()
        if pc in reached:
            continue
        current = reached[pc] = direct if pc == root else functions[pc]
        total.add(current)
        todo.extend(current.calls.values())
    total.check(effects["reachable"], f"reachable from {root}")
    require(
        sorted(reached) == effects["reachable_function_pcs"]
        and len(reached) == effects["reachable_function_count"],
        f"call graph at {root}",
    )
    for label, sites in (("invocations", total.invokes), ("wrapped_requests", total.requests)):
        pending = sites.copy()
        for site in effects[label]:
            current = root
            path = site["call_path"]
            origin = None
            for i in range(len(path) + 1):
                if current == site["context_function_pc"]:
                    key = path[i]["pc"] if label == "wrapped_requests" else site["pc"]
                    if pending.get(key) == dict(site, call_path=path[i:]):
                        origin = key
                if i < len(path):
                    edge = path[i]
                    current = reached[current].calls[edge["pc"]]
                    require(current == edge["target_pc"], f"broken CPI path at {edge['pc']}")
            require(
                site["pc"] in reached[current].invokes and origin is not None,
                f"unmatched {label} at {site['pc']} from {root}",
            )
            del pending[origin]
        require(not pending, f"missing {label} from {root}")


def check_dispatch_call(blocks, handler):
    """Find the first call on the selected edge before any new decision."""
    pc, visited = handler["match_block"], set()
    while pc not in visited:
        visited.add(pc)
        block = blocks[pc]
        for stmt in block["statements"]:
            call = stmt["operation"]
            if "syscall_hash" in stmt:
                raise ValueError(f"syscall before dispatch call in block {pc}")
            if call["kind"] == "call":
                require(
                    call["target"].get("pc") == handler["target_pc"]
                    and stmt["evidence"][0] in handler["evidence"],
                    f"wrong dispatch call at {stmt['pc']}",
                )
                return
        if len(block["successors"]) != 1:
            break
        pc = block["successors"][0]
    raise ValueError(f"missing dispatch call after branch {handler['branch_pc']}")


def check_dispatch(function):
    """Rebuild each local handler list from its annotated branch instructions."""
    root = function["start_pc"]
    indexed = iter(function["instruction_handlers"])
    blocks = {b["start_pc"]: b for b in function["blocks"]}
    for block in function["blocks"]:
        for statement in block["statements"]:
            for annotation in statement.get("annotations", []):
                op = annotation["operation"]
                if op["kind"] != "instruction_dispatch":
                    continue
                branch = statement["pc"]
                require(
                    statement is block["statements"][-1]
                    and statement["operation"]["kind"] == "branch"
                    and annotation["block"] == block["start_pc"]
                    and annotation["evidence"][0] == statement["evidence"][0]
                    and 0 < len(bytes(op["discriminator"])) == op["discriminator_length"],
                    f"invalid dispatch annotation at {branch}",
                )
                expected = dict(
                    op,
                    dispatcher_pc=root,
                    branch_pc=branch,
                    confidence=annotation["confidence"],
                    evidence=annotation["evidence"],
                )
                del expected["kind"]
                handler = next(indexed, {})
                require(
                    expected == {k: v for k, v in handler.items() if k != "effects"},
                    f"handler disagrees with dispatch at {branch}",
                )
                if handler["target_kind"] == "function":
                    check_dispatch_call(blocks, handler)
                check_wire_edge(statement["operation"], handler)
    require(next(indexed, None) is None, f"extra handler in function {root}")


def as_integer(value, width, signed):
    require(width in (8, 16, 32, 64), "invalid integer width")
    limit = 1 << width
    value %= limit
    return value - limit if signed and value >= limit // 2 else value


def check_wire_edge(branch, handler):
    """A typed instruction read can be replayed directly from the wire tag."""
    condition = branch["condition"]
    for operand in (condition["left"], condition["right"]):
        bits = condition["width"]
        if operand["kind"] == "cast":
            bits = min(bits, operand["width"])
            operand = operand["value"]
        if operand["kind"] != "instruction_data":
            continue
        start = operand["offset"]
        size = min(int(operand["width"][1:]), bits) // 8
        tag = bytes(handler["discriminator"])
        pc = handler["branch_pc"]
        require(start >= 0 and start + size == len(tag), f"discriminator width at {pc}")
        edge = comparison_edge(branch, int.from_bytes(tag[start:], "little"), operand)
        require(edge == handler["match_block"], f"discriminator selects another edge at {pc}")


def comparison_edge(branch, value, subject):
    """Replay a wire or enum comparison, preserving operand order and signedness."""
    condition = branch["condition"]
    operator = condition["operator"]
    signed = operator.startswith("signed_")

    def operand(expr):
        if expr["kind"] == "constant":
            n = expr["value"]
        elif expr["kind"] == "cast":
            require(expr["value"] == subject, "cast of unrelated operand")
            n = as_integer(value, expr["width"], expr["signed"])
        else:
            require(expr == subject, "comparison of unrelated operand")
            n = value
        return as_integer(n, condition["width"], signed)

    a, b = operand(condition["left"]), operand(condition["right"])
    selected = {
        "equal": a == b,
        "not_equal": a != b,
        "greater_than": a > b,
        "greater_or_equal": a >= b,
        "less_than": a < b,
        "less_or_equal": a <= b,
        "bit_set": bool(a & b),
    }[operator.removeprefix("signed_")]
    return branch["taken" if selected else "fallthrough"]


def check_decode_links(ir):
    """Check each wire-to-processor link and replay the concrete switch legs."""
    decoded, code = {}, {}
    for function in ir["functions"]:
        for block in function["blocks"]:
            for stmt in block["statements"]:
                code[stmt["evidence"][0]["start"]] = stmt
                for ann in stmt.get("annotations", []):
                    op = ann["operation"]
                    if op["kind"] != "instruction_decode":
                        continue
                    key = op["dispatch_branch_pc"], bytes(op["discriminator"])
                    require(
                        key not in decoded
                        and ann["evidence"][0] == stmt["evidence"][0]
                        and stmt["operation"]["kind"] == "branch"
                        and ann["block"] == stmt["block"]
                        and op["match_block"] in successors(stmt),
                        f"invalid decoder edge at {stmt['pc']}",
                    )
                    decoded[key] = ann
    for handler in ir["instruction_handlers"]:
        basis = handler["basis"]
        if basis not in ("checked_variant", "merged_variant", "decoded_variant", "spl_interface"):
            continue
        key = handler["branch_pc"], bytes(handler["discriminator"])
        ann = decoded.pop(key, None)
        require(ann is not None, f"missing wire decode for {key}")
        proof = handler["evidence"]
        size = len(ann["evidence"])
        require(
            size >= 2 and proof[1 : 1 + size] == ann["evidence"], f"unrelated decoder evidence for {key}"
        )
        route = []
        for span in proof[1 + size :]:
            stmt = code[span["start"]]
            require(stmt["evidence"] == [span], f"invalid route evidence for {key}")
            route.append(stmt)
        variant = ann["operation"]["variant"]
        require((variant is None) == (basis == "spl_interface"), f"wrong variant type for {key}")
        if variant is None:
            continue
        if route and route[-1]["operation"].get("name") == "sol_log_":
            require(route.pop()["block"] == handler["match_block"], f"unrelated log for {key}")
        # The preliminary comparisons precede the final branch in execution
        # order. Each annotation puts its own instruction first in evidence.
        read = None
        if basis != "merged_variant":
            prefix = 5 if basis == "checked_variant" else 2
            read, route = route[prefix - 1], route[prefix:]
            require(read["operation"]["kind"] == "load", f"missing variant read for {key}")
        route.append(code[proof[0]["start"]])
        first = route[0]
        require(first["operation"]["kind"] == "branch", f"missing enum comparison for {key}")
        condition = first["operation"]["condition"]
        subject = next(e for e in (condition["left"], condition["right"]) if e["kind"] != "constant")
        if subject["kind"] == "cast":
            subject = subject["value"]
        if read is None:
            require(
                subject["kind"] == "phi" and subject["block"] == first["block"], f"missing join for {key}"
            )
        else:
            require(
                subject["kind"] == "load" and subject["pc"] == read["pc"], f"wrong variant read for {key}"
            )
        current = first["block"]
        for step in route:
            require(current == step["block"], f"disconnected switch for {key}")
            current = comparison_edge(step["operation"], variant, subject)
        require(current == handler["match_block"], f"variant selects another handler for {key}")
    require(not decoded, "decoder without a matching dispatch")


def check_handler(handler, functions, blocks, edges, branches, dispatch):
    owner, branch = handler["dispatcher_pc"], handler["branch_pc"]
    target = handler["target_pc"]
    start = handler["match_block"]
    effects = handler["effects"]
    require(start in branches[owner, branch], f"no matching branch edge at {branch}")
    if handler["target_kind"] == "function":
        require(
            target in functions[owner].calls.values() and not effects.get("inline_block_pcs"),
            f"no dispatch call to {target}",
        )
        check_effects(target, effects, functions, functions[target])
        return target
    require(
        handler["target_kind"] == "inline_block" and start == target,
        f"incorrect inline target at {branch}",
    )
    # Traverse the checked edges, stopping at the next dispatch comparison.
    selected, pending, direct = set(), [start], Counts()
    while pending:
        pc = pending.pop()
        if pc in selected or (pc != start and pc in dispatch):
            continue
        selected.add(pc)
        direct.add(blocks[pc])
        pending.extend(edges[pc])
    require(sorted(selected) == effects["inline_block_pcs"], f"inline scope at {start}")
    check_effects(owner, effects, functions, direct)
    return owner


def verify(elf, output, tool):
    with (output / "semantic_ir.json").open() as stream:
        ir = json.load(stream)
    with (output / "functions.json").open() as stream:
        index = json.load(stream)
    require(ir["schema_version"] == index["schema_version"] == 2, "expected schema v2")
    for key in ("counts", "text_vm_address", "entrypoint_pc", "sbpf_version", "instruction_handlers"):
        require(ir[key] == index[key], f"index disagrees with semantic IR on {key}")
    require(ir.get("entrypoint_effects") == index.get("entrypoint_effects"), "entrypoint index")
    require(len(ir["functions"]) == len(index["functions"]), "function count differs")
    listing = disassembly(tool, elf, ir)
    blocks, functions, total = {}, {}, Counts()
    edges, branches, dispatch = {}, {}, set()
    for function, summary in zip(ir["functions"], index["functions"]):
        root = function["start_pc"]
        require(function["is_entrypoint"] == (root == ir["entrypoint_pc"]), f"entrypoint flag at {root}")
        for key in (
            "start_pc",
            "name",
            "is_entrypoint",
            "effects",
            "instruction_handlers",
            "handler_branch_pcs",
            "total_low_operations",
            "unknown_operations",
        ):
            require(summary.get(key) == function.get(key), f"function index {key} at {root}")
        starts = {b["start_pc"] for b in function["blocks"]}
        require(len(starts) == summary["block_count"], f"block count at {root}")
        predecessors = defaultdict(set)
        require(root == function["blocks"][0]["start_pc"], f"function start at {root}")
        counts = functions[root] = Counts()
        for block in function["blocks"]:
            pc = block["start_pc"]
            stats = blocks[pc] = Counts()
            require(pc == block["statements"][0]["pc"], f"block start at {pc}")
            for statement in block["statements"]:
                decoded = next(listing, None)
                require(decoded, "extra semantic statement")
                require(statement["block"] == pc, f"statement in wrong block at {pc}")
                check_instruction(decoded, statement, ir, stats, root)
                if statement["operation"]["kind"] in ("jump", "branch", "return", "terminate"):
                    require(statement is block["statements"][-1], f"early terminator at {statement['pc']}")
            last = block["statements"][-1]
            edges[pc] = successors(last) & starts
            require(edges[pc] == set(block["successors"]), f"block successors at {pc}")
            for dest in edges[pc]:
                predecessors[dest].add(pc)
            if last["operation"]["kind"] == "branch":
                branches[root, last["pc"]] = edges[pc]
                if any(
                    a["operation"]["kind"] in ("instruction_dispatch", "framework_dispatch")
                    for a in last.get("annotations", [])
                ):
                    dispatch.add(pc)
            counts.add(stats)
        for block in function["blocks"]:
            pc = block["start_pc"]
            require(predecessors[pc] == set(block["predecessors"]), f"block predecessors at {pc}")
        effects = function["effects"]
        counts.check(effects["counts"], f"function {root}")
        calls = [{"pc": pc, "target_pc": t} for pc, t in counts.calls.items()]
        require(
            effects["direct_calls"] == calls and effects["unresolved_call_pcs"] == counts.indirect,
            f"call edges at {root}",
        )
        require(
            effects["invocations"] == list(counts.invokes.values())
            and effects["wrapped_requests"] == list(counts.requests.values()),
            f"CPIs at {root}",
        )
        require(
            summary["semantic_statement_count"]
            == summary["total_low_operations"]
            == effects["counts"]["instructions"],
            f"instruction count at {root}",
        )
        check_dispatch(function)
        total.add(counts)
    require(next(listing, None) is None, "missing semantic statement")
    total.check(ir["counts"], "program")
    require(ir["total_low_operations"] == ir["counts"]["instructions"], "total operation count")
    require(ir["entrypoint_pc"] in functions, "missing entrypoint function")
    require(set(total.calls.values()) <= functions.keys(), "missing direct call target")
    handlers = ir["instruction_handlers"]
    require(handlers == [h for f in ir["functions"] for h in f["instruction_handlers"]], "handler index")
    check_decode_links(ir)
    references = defaultdict(set)
    for handler in handlers:
        owner = check_handler(handler, functions, blocks, edges, branches, dispatch)
        references[owner].add(handler["branch_pc"])
    for function in ir["functions"]:
        root = function["start_pc"]
        require(
            function.get("handler_branch_pcs", []) == sorted(references[root]),
            f"handler references at {root}",
        )
    require(bool(handlers) != bool(ir.get("entrypoint_effects")), "entrypoint fallback")
    if not handlers:
        entry = ir["entrypoint_pc"]
        check_effects(entry, ir["entrypoint_effects"], functions, functions[entry])
    result = total.totals()
    return {
        "instructions": result["instructions"],
        "arithmetic": total.arithmetic,
        "add64": total.by_mnemonic["add64"],
        "cpi_calls": result["cpi_calls"],
        "token_transfers": result["token_transfers"],
        "system_transfers": result["system_transfers"],
        "handlers": len(handlers),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path, help="the same local ELF passed to decompile")
    parser.add_argument("output", type=Path, help="directory containing the decompiler JSON")
    parser.add_argument("--llvm-objdump", default="llvm-objdump", help="Solana platform-tools binary")
    args = parser.parse_args()
    try:
        result = verify(args.elf, args.output, args.llvm_objdump)
    except (
        OSError,
        subprocess.CalledProcessError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        StopIteration,
        struct.error,
    ) as exc:
        sys.exit(f"verification failed: {exc}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
