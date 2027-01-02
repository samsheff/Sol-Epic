#!/usr/bin/env python3
"""Compare the local interpreter and a validator at one finalized mainnet slot.

Only the unsigned fixtures constructed here are sent to simulateTransaction.
There is no wallet, secret key, signing or transaction submission path.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JUPITER = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"
ASSOCIATED = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
PUMPSWAP = "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA"
TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SYSTEM = "11111111111111111111111111111111"
MINT = "So11111111111111111111111111111111111111112"
# A public funded system account stands in for an unsigned payer.
PAYER = "7jtWrBuj9k2E5RnoHGWSBosBwqwjZMvEnhe9qGLJdhT4"
LEDGER = "8PtboWu4asgNuwyU4nisviRmxvJkDvi6g2XbKgR8sbfs"
OWNER = "CpB7JXYvy9jZYL8uKXx99ahV9ZDGtwARfVxQo5KyfS9f"
ATA = "3jrQLxZXKkoTdwyLJzC6Xo8ZC3HuNbhoWw7TSqeWSEhF"
TABLE = "3oy9ojnsDzqmMNi87Gs7Hn5v3MPVqnWjG9k8BmzKR7yW"
OPTIONS = {
    "encoding": "base64",
    "commitment": "finalized",
    "replaceRecentBlockhash": True,
    "innerInstructions": True,
    "accounts": {"addresses": [LEDGER, ATA], "encoding": "base64"},
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def pubkey(address):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for character in address:
        n = n * 58 + alphabet.index(character)
    return n.to_bytes(32, "big")


def vector(items):
    # All fixture vectors fit in the single-byte form of Solana short_vec.
    require(len(items) < 128, "oversized fixture vector")
    return bytes([len(items)]) + b"".join(items)


def instruction(program, accounts, data):
    return bytes([program]) + vector([bytes([i]) for i in accounts]) + bytes([len(data)]) + data


def route_fixture():
    wire = (ROOT / "test_cases/mainnet_simulation/route-v1.tx").read_text().strip()
    data = base64.b64decode(wire, validate=True)
    require(data[:2] == bytes([129, 2]) and data[-128:] == bytes(128) and data[8:40] == bytes(32),
            "expected an unsigned v1 route with a cleared lifetime specifier")
    return {"route": wire}


def fixtures():
    def discriminator(name):
        return hashlib.sha256(("global:" + name).encode()).digest()[:8]

    signatures = vector([bytes(64), bytes(64)])
    static = vector(list(map(pubkey, [PAYER, LEDGER, ATA, JUPITER, ASSOCIATED, OWNER])))
    # v0, two writable signers, three read-only static accounts and a zero hash.
    header = signatures + bytes([128, 2, 0, 3]) + static + bytes(32)
    # The table supplies System, wrapped SOL mint and Token, in this order.
    lookup = vector([pubkey(TABLE) + bytes([0, 3, 19, 23, 20])])
    create_ata = instruction(4, [0, 2, 5, 7, 6, 8], b"\x01")
    create = instruction(3, [1, 0, 6], discriminator("create_token_ledger"))
    update = instruction(3, [1, 2], discriminator("set_token_ledger"))
    legacy = signatures + bytes([2, 0, 2]) + vector(list(map(pubkey, [PAYER, LEDGER, SYSTEM, JUPITER]))) + bytes(32)

    def v1(mask, config):
        # V1 places the signature bytes at the end, configuration values after
        # the addresses and a fixed-size header before the instruction bodies.
        prefix = bytes([129, 2, 0, 2]) + struct.pack("<I", mask) + bytes(32) + bytes([1, 4])
        keys = b"".join(map(pubkey, [PAYER, LEDGER, SYSTEM, JUPITER]))
        create_ledger = bytes([3, 3, 8, 0, 1, 0, 2]) + discriminator("create_token_ledger")
        return prefix + keys + config + create_ledger + bytes(128)

    cases = {
        "ledger": header + vector([create_ata, create, update]) + lookup,
        "duplicate": header + vector([create_ata, create, create, update]) + lookup,
        "empty": legacy + vector([instruction(3, [1, 0, 2], b"")]),
        "v1-budget": v1(15, struct.pack("<QII", 333, 200_000, 4_194_304)),
        "v1-zero": v1(0, b""),
    }
    return {key: base64.b64encode(data).decode() for key, data in cases.items()}


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as response:
        envelope = json.load(response)
    require("result" in envelope, f"{method} failed with {envelope.get('error')}")
    return envelope["result"]


def capture(binary, endpoint, directory, cases, options):
    # Let the application discover ProgramData, lookup and sysvar dependencies.
    # Public endpoints don't support reading an arbitrary historical bank, so
    # refresh every account together with the reference simulations below.
    seed = directory / "discovery"
    addresses = options.get("accounts", {}).get("addresses", [])
    requested = [arg for key in addresses for arg in ["--account", key]]
    try:
        discovery = subprocess.run([
            str(binary), "simulate", "--rpc-url", endpoint,
            "--transaction-file", str(directory / (next(iter(cases)) + ".tx")),
            "--replace-recent-blockhash", *requested,
            "--level", "summary", "--out-dir", str(seed), "--json",
        ], stdout=subprocess.DEVNULL, timeout=180)
    except subprocess.TimeoutExpired:
        # CalledProcessError and TimeoutExpired include the entire argv,
        # possibly exposing a provider credential embedded in the URL.
        raise RuntimeError("account discovery timed out") from None
    require(discovery.returncode == 0, "account discovery failed")
    bank = json.loads((seed / "snapshot.json").read_text())
    keys = list(bank["accounts"])
    require(0 < len(keys) <= 100, "fixture must fit in one account read")
    requests = [
        ("getLatestBlockhash", [{"commitment": "finalized"}]),
        ("getMultipleAccounts", [keys, {"encoding": "base64", "commitment": "finalized"}]),
    ] + [("simulateTransaction", [tx, options]) for tx in cases.values()]

    def read(pair):
        return rpc(endpoint, *pair)

    with ThreadPoolExecutor(max_workers=len(requests)) as pool:
        for attempt in range(8):
            try:
                latest, accounts, *reference = pool.map(read, requests)
            except urllib.error.HTTPError as error:
                if error.code != 429:
                    raise
                delay = min(30, int(error.headers.get("Retry-After", 2)))
                print(f"Provider rate limit, retrying in {delay} seconds", flush=True)
                time.sleep(delay)
                continue
            slots = {r["context"]["slot"] for r in [latest, accounts, *reference]}
            if len(slots) == 1:
                break
            print(f"Different reference slots {sorted(slots)}, retrying", flush=True)
        else:
            raise RuntimeError("could not obtain a same-slot reference, try a dedicated RPC")
    require(len(keys) == len(accounts["value"]), "incomplete account response")
    bank.update(context=accounts["context"], accounts=dict(zip(keys, accounts["value"])), latest=latest["value"])
    if "ledger" in cases:
        require(bank["accounts"][LEDGER] is None and bank["accounts"][ATA] is None,
                "fixture ledger or token address now exists")
    # The replay command validates the bank slot, feature epoch, recent hashes
    # and the complete dependency set again before starting the VM.
    write_json(directory / "snapshot.json", bank)
    for name, result in zip(cases, reference):
        write_json(directory / (name + "-validator.json"), result)


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")


def compare(expected, actual, path="result"):
    if isinstance(expected, dict) and isinstance(actual, dict):
        require(expected.keys() == actual.keys(), f"{path} fields differ: {expected.keys() ^ actual.keys()}")
        for key, value in expected.items():
            compare(value, actual[key], f"{path}.{key}")
    elif isinstance(expected, list) and isinstance(actual, list):
        require(len(expected) == len(actual), f"{path} lengths differ")
        for i, value in enumerate(expected):
            compare(value, actual[i], f"{path}[{i}]")
    else:
        require(expected == actual and type(expected) is type(actual),
                f"{path} differs: validator {str(expected)[:200]}, local {str(actual)[:200]}")


def verify_trace(name, result):
    value = result["value"]
    trace = value["trace"]
    programs = trace["programs"]
    frames = trace["frames"]
    if name == "v1-zero":
        require(value["err"] == "MaxLoadedAccountsDataSizeExceeded" and not frames,
                "expected early v1 account budget failure")
        return
    require(programs[JUPITER]["mapped"], "Jupiter has no source map")
    require(trace["stepCount"] == sum(f["stepCount"] for f in frames), "missing sBPF steps")
    require(all(p["mapped"] for p in programs.values()), "could not map all sBPF programs")
    require(trace["nextOffset"] is None, "path too long for a single verification page")
    by_id = {frame["id"]: frame for frame in frames}
    by_step = {event["step"]: event for event in trace["steps"]}
    for frame in frames:
        if frame["stepCount"]:
            require(by_step[frame["firstStep"]]["frame"] == frame["id"], "wrong first step")
            require(by_step[frame["lastStep"]]["pc"] == frame["lastPc"], "wrong final step")
        for account in frame["accounts"]:
            key = trace["accountKeys"][account["index"]]
            require(key["address"] == account["address"], "incorrect instruction account")
        if frame["parent"] is not None:
            call = by_step[frame["callerStep"]]
            require(call["frame"] == frame["parent"] and call["pc"] == frame["callerPc"]
                    and call["cpiFrame"] == frame["id"], "bad CPI link")
            if frame["stepCount"]:
                require(frame["firstStep"] == frame["callerStep"] + 1, "CPI ordering changed")
    for event in trace["steps"]:
        image = programs[by_id[event["frame"]]["programId"]]
        site = image["sources"][str(event["pc"])]
        require(site["pc"] == event["pc"] and site["statement"] and site["assembly"],
                "step does not resolve to its decompiler site")
    fail = trace["failure"]
    if name == "route":
        require(PUMPSWAP in programs, "route no longer reaches PumpSwap at this slot")
        if fail is None:
            require({TOKEN_2022, TOKEN, ASSOCIATED} <= programs.keys(), "missing swap programs")
            require(any(f["depth"] >= 3 for f in frames), "missing nested CPIs")
            require(any("amountDelta" in c.get("token", {}) for c in trace["accountChanges"]),
                    "missing token changes")
    elif name == "ledger":
        require(value["err"] is None and fail is None, "expected successful token ledger")
        require({JUPITER, TOKEN, ASSOCIATED} <= programs.keys(), "expected three executed sBPF images")
        require(value["loadedAddresses"]["readonly"] == [SYSTEM, MINT, TOKEN], "unexpected table entries")
        require(value["accounts"][0]["owner"] == JUPITER and value["accounts"][1]["owner"] == TOKEN,
                "incorrect created accounts")
        require(sum(f["parent"] is not None for f in frames) >= 5, "missing CPIs")
    elif name == "v1-budget":
        require(fail is None and trace["budget"]["priorityFeeLamports"] == 333, "wrong v1 budget")
    elif name == "duplicate":
        require(fail["instructionIndex"] == 2 and fail["programId"] == SYSTEM, "wrong CPI failure")
        require(fail["knownError"]["name"] == "AccountAlreadyInUse", "wrong decoded System error")
        require(fail["decoded"]["parsed"]["type"] == "createAccount", "wrong failed CPI data")
        require("callerPc" in fail and fail["callerLocation"]["statement"], "missing failing CPI call site")
        require(all(f["instructionIndex"] < 3 for f in frames), "reported execution after failure")
        require([c["address"] for c in trace["accountChanges"]] == [PAYER], "rollback left writes")
        require(fail["account"] == LEDGER and fail["earlierCreation"]["instructionIndex"] == 1,
                "missing evidence of the earlier successful creation")
        discarded = {c["address"]: c for c in trace["rolledBackChanges"]}
        require(set(discarded) == {PAYER, LEDGER, ATA}, "missing rolled-back account changes")
        require(discarded[LEDGER]["after"]["owner"] == JUPITER and
                discarded[ATA]["after"]["owner"] == TOKEN, "wrong discarded account owners")
        require(sum(int(c["lamportDelta"]) for c in discarded.values()) == 0,
                "discarded transfers should exclude fees")
    else:
        require(fail["programId"] == JUPITER and fail["lastLocation"]["statement"], "missing panic site")
        require(fail["panicSource"]["file"].endswith(".rs"), "missing panic source")
        require(any(d["branch"]["left"] == "0"
                    and d["branch"].get("leftSource", {}).get("field") == "instructionLength"
                    for d in fail["decisions"]), "no decision tied to the zero-length input")


def check_memory(url, wire, options, directory, expected):
    """Validate mapped VM reads against bytes external to the tracer."""
    frames = expected["value"]["trace"]["frames"]
    index = next(f["instructionIndex"] for f in frames if f["programId"] == PUMPSWAP)
    page = {"level": "full", "instructionIndex": index, "maxSteps": 20000}
    full = rpc(url, "debugTransaction", [wire, dict(options, trace=page)])
    trace = full["value"].pop("trace")
    compare({k: v for k, v in expected["value"].items() if k != "trace"}, full["value"])
    bank = json.loads((directory / "snapshot.json").read_text())["accounts"]
    readonly = {key["address"] for key in trace["accountKeys"]}
    for frame in frames:
        readonly.difference_update(a["address"] for a in frame["accounts"] if a["writable"])
    data = {key: base64.b64decode(bank[key]["data"][0]) for key in readonly if bank[key]}
    inputs = {f["id"]: bytes.fromhex(f["dataHex"]) for f in frames}
    counts = {"data": 0, "key": 0, "instructionData": 0}
    loads = {}
    origins = 0
    for event in trace["steps"]:
        branch = event.get("branch", {})
        for side in ("left", "right"):
            provenance = branch.get(side + "Source")
            if provenance is None:
                continue
            producer = loads[provenance["step"]]
            require(event["frame"] == producer["frame"] and producer["pc"] == provenance["pc"],
                    "branch input came from a different instruction or invocation")
            memory = producer["memory"]
            require(provenance == dict(memory["source"], step=producer["step"], pc=producer["pc"],
                                       address=memory["address"], bytes=memory["bytes"], value=memory["value"]),
                    "branch source does not match the original load")
            mask = (1 << branch["width"]) - 1
            require(int(branch[side]) & mask == int(memory["value"], 16) & mask,
                    "branch operand differs from the loaded bytes")
            origins += 1
        if event["kind"] != "load":
            continue
        loads[event["step"]] = event
        read = event["memory"]
        source = read["source"]
        field = source.get("field")
        if field == "instructionData":
            raw = inputs[event["frame"]]
        elif field == "key":
            raw = pubkey(source["account"])
        elif field == "data" and source["account"] in data:
            raw = data[source["account"]]
        else:
            continue
        start = source["offset"]
        chunk = raw[start:start + read["bytes"]]
        require(len(chunk) == read["bytes"] and int.from_bytes(chunk, "little") == int(read["value"], 16),
                f"incorrect {field} mapping at step {event['step']}")
        counts[field] += 1
    require(all(counts.values()), f"insufficient memory coverage {counts}")
    print(f"Verified {sum(counts.values())} VM reads against public keys, instructions and immutable data.")
    require(origins > 0, "no traced branch inputs")
    print(f"Verified {origins} branch operands against their producing VM loads.")
    # Select one repeated branch in a single invocation. Its step numbers
    # and operands must be stable.
    visits = {}
    for event in expected["value"]["trace"]["steps"]:
        if "branch" in event:
            visits.setdefault((event["frame"], event["pc"]), []).append(event)
    (frame, pc), matches = max(visits.items(), key=lambda item: len(item[1]))
    require(len(matches) > 1, "no repeated branch in route")
    query = {"frame": frame, "pc": pc, "maxSteps": 20000}
    filtered = rpc(url, "debugTransaction", [wire, dict(options, trace=query)])
    selected = filtered["value"].pop("trace")
    compare(matches, selected["steps"], "filtered trace")
    compare(full["value"], filtered["value"])
    print(f"Verified {len(matches)} visits to frame {frame}, PC {pc} in isolation.")


def check_reads(url, wire, debug):
    """Use the independent simulation's fee and pre-transaction token balances."""
    value = debug["value"]
    tx = base64.b64decode(wire, validate=True)
    if tx[0] == 129:
        message = tx[:-64 * tx[1]]
    else:
        require(0 < tx[0] < 128, "expected a one-byte signature count")
        message = tx[1 + 64 * tx[0]:]
    fee = rpc(url, "getFeeForMessage", [base64.b64encode(message).decode()])
    require(fee["context"]["slot"] == debug["context"]["slot"], "wrong fee slot")
    compare(value["fee"], fee["value"], "estimated fee")
    keys = value["trace"]["accountKeys"]
    for token in value["preTokenBalances"]:
        key = keys[token["accountIndex"]]["address"]
        balance = rpc(url, "getTokenAccountBalance", [key])
        require(balance["context"]["slot"] == debug["context"]["slot"], "wrong token slot")
        compare(token["uiTokenAmount"], balance["value"], "token balance")
    if value["preTokenBalances"]:
        print(f"Fee and {len(value['preTokenBalances'])} token balance reads matched.")


def check_debugger(binary, directory, expected):
    """Discover the real call site from this run, so upgrades can move PCs."""
    trace = expected["value"]["trace"]
    frames = {frame["id"]: frame for frame in trace["frames"]}
    child = next(f for f in frames.values()
                 if f["programId"] == PUMPSWAP and f["parent"] is not None
                 and frames[f["parent"]]["programId"] == JUPITER)
    entry = trace["programs"][PUMPSWAP]["entrypointPc"]
    call = child["callerPc"]
    commands = [f"b {JUPITER}:{call}", "c", "s", "input", "accounts"]
    # The CLI initially pauses at the first executable sBPF entrypoint.
    first = trace["steps"][0]
    stops = [first["pc"], call, entry]
    nested = next((f for f in frames.values() if f["parent"] == child["id"]), None)
    if nested:
        site = nested["callerPc"]
        commands.append(f"u {site}")
        stops.append(site)
    commands.extend(["regs", "x r1 16", "n", "c", "q"])
    run = subprocess.run([
        str(binary), "debug", "--snapshot", str(directory / "snapshot.json"),
        "--max-steps", "20000", "--json",
    ], input="\n".join(commands) + "\n", text=True, capture_output=True, timeout=240)
    (directory / "debugger.log").write_text(run.stderr)
    require(run.returncode == 0, "interactive debugger failed, see debugger.log")
    actual = [int(pc) for pc in re.findall(r"\bPC (\d+)\s+\d+ CU left", run.stderr)]
    require(actual[:len(stops)] == stops, f"expected live stops {stops}, got {actual}")
    parent_call = next(event for event in trace["steps"] if event["step"] == child["callerStep"])
    if parent_call["nextPc"] is not None:
        require(actual[-1] == parent_call["nextPc"], "debugger did not return to the parent PC")
    require(re.search(r"0x[0-9a-f]+  [0-9a-f]{32}  ", run.stderr), "missing live memory read")
    require(child["dataHex"][:32] in run.stderr, "live instruction bytes differ from PumpSwap's CPI")
    for i, account in enumerate(child["accounts"]):
        require(f"[{i}] {account['address']}" in run.stderr, "wrong live CPI account")
    compare(expected, json.loads(run.stdout))
    print(f"Live debugger passed at PCs {stops}. Entire trace matches uninterrupted execution.")
    # Find a repeated PC inside a nested invocation. A normal PC breakpoint
    # would stop too early, possibly even in a different frame.
    seen = set()
    repeated = None
    for event in trace["steps"]:
        frame = frames[event["frame"]]
        if frame["depth"] < 3:
            continue
        site = (event["frame"], event["pc"])
        if site in seen:
            repeated = event
            break
        seen.add(site)
    require(repeated is not None, "no repeated PC inside a nested invocation")
    check_stop(binary, directory, "route", expected, frames[repeated["frame"]], repeated["pc"],
               ["--break-step", str(repeated["step"])])


def check_stop(binary, directory, name, expected, frame, pc, args):
    addresses = [] if name == "route" else ["--account", LEDGER, "--account", ATA]
    run = subprocess.run([
        str(binary), "debug", "--snapshot", str(directory / "snapshot.json"),
        "--transaction-file", str(directory / (name + ".tx")), "--replace-recent-blockhash",
        "--max-steps", "20000", "--json", *addresses, *args,
    ], input="input\naccounts\nq\n", text=True, capture_output=True, timeout=240)
    (directory / (name + "-stop.log")).write_text(run.stderr)
    stop = f"Reached ix {frame['instructionIndex']}  f{frame['id']}  {frame['programId']}  PC {pc}."
    require(run.returncode == 0 and stop in run.stderr, f"failed to seek to {stop}")
    require("All registers match the trace." in run.stderr, "no register verification at breakpoint")
    require("input mapping unavailable" not in run.stderr, "could not read live instruction accounts")
    compare(expected, json.loads(run.stdout))
    print(f"{name} {' '.join(args)} passed. {stop}")


def verify(binary, directory, cases, options, debugger):
    # Serve the portable capture and exercise the public JSON-RPC endpoints.
    with subprocess.Popen([str(binary), "rpc", "--snapshot", str(directory / "snapshot.json"),
                           "--bind", "127.0.0.1:0"], stderr=subprocess.PIPE, text=True) as server:
        try:
            line = server.stderr.readline().strip()
            require("listening at http://127.0.0.1:" in line, f"failed to start RPC: {line}")
            url = line.split()[-1]
            slot = rpc(url, "getSlot", [])
            print(f"Finalized slot {slot}")
            for name, wire in cases.items():
                expected = json.loads((directory / (name + "-validator.json")).read_text())
                require(slot == expected["context"]["slot"], "reference bank differs from local bank")
                standard = rpc(url, "simulateTransaction", [wire, options])
                debug = rpc(url, "debugTransaction", [wire, dict(options, trace={"maxSteps": 20000})])
                write_json(directory / (name + "-local.json"), debug)
                compare(expected["value"], standard["value"])
                compare(expected["value"], {k: v for k, v in debug["value"].items() if k != "trace"})
                verify_trace(name, debug)
                check_reads(url, wire, debug)
                value = debug["value"]
                trace = value["trace"]
                print(f"{name} passed all {len(expected['value'])} fields, "
                      f"{value['unitsConsumed']} CU, {trace['stepCount']} VM steps, "
                      f"{len(trace['frames'])} invocations")
                if name == "route":
                    print("PumpSwap ELF SHA-256", trace["programs"][PUMPSWAP]["elfSha256"])
                    if debugger:
                        check_memory(url, wire, options, directory, debug)
                if name in ("ledger", "route"):
                    print("Jupiter ELF SHA-256", trace["programs"][JUPITER]["elfSha256"])
                if name in ("duplicate", "empty") and debugger:
                    failure = trace["failure"]
                    stack = failure["invocationStack"]
                    stopped = next(f for f in reversed(stack) if f["lastPc"] is not None)
                    frame = next(f for f in trace["frames"] if f["id"] == stopped["frame"])
                    check_stop(binary, directory, name, debug, frame, frame["lastPc"], ["--break-on-error"])
        finally:
            server.terminate()
            server.wait(timeout=10)
    if debugger and "route" in cases:
        check_debugger(binary, directory, debug)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/sol-azy")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "target/simulation-check")
    parser.add_argument("--rpc-url", default=os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com"))
    parser.add_argument("--route", action="store_true", help="check a public Jupiter/PumpSwap v1 route instead")
    parser.add_argument("--debugger", action="store_true", help="test live failure stops or step into PumpSwap during --route replay")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--fixtures-only", action="store_true", help="write unsigned transactions offline and exit")
    mode.add_argument("--offline", action="store_true", help="check a previous capture without contacting mainnet")
    args = parser.parse_args()
    if args.debugger and args.fixtures_only:
        parser.error("--debugger requires a bank capture")
    cases = route_fixture() if args.route else fixtures()
    options = dict(OPTIONS)
    directory = args.out_dir
    if args.route:
        directory = directory / "route"
        options.pop("accounts")
    directory.mkdir(parents=True, exist_ok=True)
    for name, wire in cases.items():
        (directory / (name + ".tx")).write_text(wire + "\n")
    if args.fixtures_only:
        print(directory)
        return
    if not args.offline:
        capture(args.binary, args.rpc_url, directory, cases, options)
    verify(args.binary, directory, cases, options, args.debugger)


if __name__ == "__main__":
    main()
