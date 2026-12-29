import hashlib

ZERO32 = b"\x00" * 32
COMMITMENT_PREFIX = bytes.fromhex("6a24aa21a9ed")


class ProofError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def read_varint(data, pos):
    if pos >= len(data):
        raise ProofError("TRUNCATED")
    first = data[pos]
    if first < 0xFD:
        return first, pos + 1
    if first == 0xFD:
        end = pos + 3
        if end > len(data):
            raise ProofError("TRUNCATED")
        v = int.from_bytes(data[pos + 1:end], "little")
        if v < 0xFD:
            raise ProofError("BAD_VARINT")
        return v, end
    if first == 0xFE:
        end = pos + 5
        if end > len(data):
            raise ProofError("TRUNCATED")
        v = int.from_bytes(data[pos + 1:end], "little")
        if v <= 0xFFFF:
            raise ProofError("BAD_VARINT")
        return v, end
    end = pos + 9
    if end > len(data):
        raise ProofError("TRUNCATED")
    v = int.from_bytes(data[pos + 1:end], "little")
    if v <= 0xFFFFFFFF:
        raise ProofError("BAD_VARINT")
    return v, end


def parse_tx(data, pos):
    start = pos
    if pos + 4 > len(data):
        raise ProofError("TRUNCATED")
    pos += 4
    has_witness = False
    if pos < len(data) and data[pos] == 0x00:
        if pos + 2 > len(data):
            raise ProofError("TRUNCATED")
        if data[pos + 1] != 0x01:
            raise ProofError("BAD_TX")
        has_witness = True
        pos += 2
    vin_count, pos = read_varint(data, pos)
    inputs = []
    for _ in range(vin_count):
        if pos + 36 > len(data):
            raise ProofError("TRUNCATED")
        prevout = data[pos:pos + 36]
        pos += 36
        script_len, pos = read_varint(data, pos)
        if pos + script_len > len(data):
            raise ProofError("TRUNCATED")
        pos += script_len
        pos += 4
        inputs.append(prevout)
    vout_count, pos = read_varint(data, pos)
    outputs = []
    for _ in range(vout_count):
        if pos + 8 > len(data):
            raise ProofError("TRUNCATED")
        pos += 8
        script_len, pos = read_varint(data, pos)
        if pos + script_len > len(data):
            raise ProofError("TRUNCATED")
        script = data[pos:pos + script_len]
        pos += script_len
        outputs.append(script)
    no_witness_end = pos
    witness_items = []
    if has_witness:
        for _ in range(vin_count):
            cnt, pos = read_varint(data, pos)
            items = []
            for _ in range(cnt):
                l, pos = read_varint(data, pos)
                if pos + l > len(data):
                    raise ProofError("TRUNCATED")
                items.append(data[pos:pos + l])
                pos += l
            witness_items.append(items)
        if all(len(items) == 0 for items in witness_items):
            raise ProofError("BAD_TX")
    if pos + 4 > len(data):
        raise ProofError("TRUNCATED")
    pos += 4
    return {
        "start": start,
        "end": pos,
        "no_witness_end": no_witness_end,
        "inputs": inputs,
        "outputs": outputs,
        "witness_items": witness_items,
        "has_witness": has_witness,
    }


def fold(leaf, branch, position):
    node = leaf
    for i in range(len(branch)):
        if ((position >> i) & 1) == 0:
            node = sha256d(node + branch[i])
        else:
            if branch[i] == node:
                raise ProofError("SIBLING")
            node = sha256d(branch[i] + node)
    return node


def width(tx_count, h):
    return (tx_count + (1 << h) - 1) >> h


def extract(tx_count, hashes, flags, height):
    bits_used = 0
    hashes_used = 0
    matches = []
    nbits = len(flags) * 8

    def visit(h, pos):
        nonlocal bits_used, hashes_used
        if bits_used == nbits:
            raise ProofError("EXTRACT")
        bit = (flags[bits_used // 8] >> (bits_used % 8)) & 1
        bits_used += 1
        if h == 0 or bit == 0:
            if hashes_used == len(hashes):
                raise ProofError("EXTRACT")
            node = hashes[hashes_used]
            hashes_used += 1
            if h == 0 and bit == 1:
                matches.append((pos, node))
            return node
        left = visit(h - 1, 2 * pos)
        if 2 * pos + 1 < width(tx_count, h - 1):
            right = visit(h - 1, 2 * pos + 1)
            if right == left:
                raise ProofError("SIBLING")
        else:
            right = left
        return sha256d(left + right)

    root = visit(height, 0)
    if hashes_used != len(hashes):
        raise ProofError("EXTRACT")
    if len(flags) != (bits_used + 7) // 8:
        raise ProofError("EXTRACT")
    return root, matches


def parse_tree(data, pos):
    if pos + 4 > len(data):
        raise ProofError("TRUNCATED")
    tx_count = int.from_bytes(data[pos:pos + 4], "little")
    pos += 4
    hash_count, pos = read_varint(data, pos)
    if pos + 32 * hash_count > len(data):
        raise ProofError("TRUNCATED")
    hashes = [data[pos + 32 * i:pos + 32 * i + 32] for i in range(hash_count)]
    pos += 32 * hash_count
    flag_count, pos = read_varint(data, pos)
    if pos + flag_count > len(data):
        raise ProofError("TRUNCATED")
    flags = data[pos:pos + flag_count]
    pos += flag_count
    return {"tx_count": tx_count, "hashes": hashes, "flags": flags}, pos


def txid_and_wtxid(data, tx):
    start = tx["start"]
    end = tx["end"]
    if tx["has_witness"]:
        legacy = data[start:start + 4] + data[start + 6:tx["no_witness_end"]] + data[end - 4:end]
    else:
        legacy = data[start:end]
    txid = sha256d(legacy)
    wtxid = sha256d(data[start:end])
    return txid, wtxid


def commitment_output(tx):
    best = None
    for idx, script in enumerate(tx["outputs"]):
        if len(script) >= 38 and script[:6] == COMMITMENT_PREFIX:
            best = (idx, script[6:38])
    return best


def verify(proof_bytes, segwit_active):
    data = proof_bytes
    pos = 0
    if not data:
        raise ProofError("BAD_FORMAT")
    first = data[0]
    fmt1 = False
    version = None
    if first == 0x01:
        fmt1 = True
        pos = 1
    else:
        if len(data) < 4:
            raise ProofError("TRUNCATED")
        version = int.from_bytes(data[:4], "little", signed=True)
        if version not in (-1, -3):
            raise ProofError("BAD_FORMAT")
        pos = 4

    header = None
    txid_tree = None
    wtxid_tree = None
    coinbase_branch = None
    prove_coinbase = None
    depth = None
    entries = []
    txid_matches = None

    if fmt1:
        if pos + 80 > len(data):
            raise ProofError("TRUNCATED")
        header = data[pos:pos + 80]
        pos += 80
        tx = parse_tx(data, pos)
        pos = tx["end"]
        if pos >= len(data):
            raise ProofError("TRUNCATED")
        depth = data[pos]
        pos += 1
        if depth > 32:
            raise ProofError("BAD_DEPTH")
        if pos + 32 * depth > len(data):
            raise ProofError("TRUNCATED")
        coinbase_branch = [data[pos + 32 * i:pos + 32 * i + 32] for i in range(depth)]
        pos += 32 * depth
        entry_count, pos = read_varint(data, pos)
        if entry_count > (1 << depth):
            raise ProofError("TOO_MANY_ENTRIES")
        for _ in range(entry_count):
            if pos + 36 + 32 * depth > len(data):
                raise ProofError("TRUNCATED")
            epos = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
            wtxid = data[pos:pos + 32]
            pos += 32
            branch = [data[pos + 32 * i:pos + 32 * i + 32] for i in range(depth)]
            pos += 32 * depth
            entries.append((epos, wtxid, branch))
    else:
        if pos + 80 > len(data):
            raise ProofError("TRUNCATED")
        header = data[pos:pos + 80]
        pos += 80
        if version == -1:
            txid_tree, pos = parse_tree(data, pos)
            tx = parse_tx(data, pos)
            pos = tx["end"]
            if pos >= len(data):
                raise ProofError("TRUNCATED")
            prove_coinbase = data[pos]
            pos += 1
            if prove_coinbase not in (0x00, 0x01):
                raise ProofError("BAD_PROVE")
        else:
            tx = parse_tx(data, pos)
            pos = tx["end"]
            wtxid_tree, pos = parse_tree(data, pos)
            if wtxid_tree["tx_count"] < 1 or wtxid_tree["tx_count"] > 16666:
                raise ProofError("BAD_TXCOUNT")
            h = 0
            while (1 << h) < wtxid_tree["tx_count"]:
                h += 1
            if pos + 32 * h > len(data):
                raise ProofError("TRUNCATED")
            coinbase_branch = [data[pos + 32 * i:pos + 32 * i + 32] for i in range(h)]
            pos += 32 * h

    if pos != len(data):
        raise ProofError("BYTES_LEFT")

    if len(tx["inputs"]) != 1 or tx["inputs"][0] != ZERO32 + b"\xff\xff\xff\xff":
        raise ProofError("BAD_COINBASE")

    coinbase_txid, coinbase_wtxid = txid_and_wtxid(data, tx)
    merkle_root = header[36:68]

    if fmt1 or version == -3:
        if fold(coinbase_txid, coinbase_branch, 0) != merkle_root:
            raise ProofError("BAD_COINBASE_BRANCH")
    else:
        txc = txid_tree["tx_count"]
        if txc < 1 or txc > 16666:
            raise ProofError("BAD_TXCOUNT")
        h = 0
        while (1 << h) < txc:
            h += 1
        root, matches = extract(txc, txid_tree["hashes"], txid_tree["flags"], h)
        if root != merkle_root:
            raise ProofError("BAD_ROOT")
        if not matches or matches[0] != (0, coinbase_txid):
            raise ProofError("BAD_COINBASE_MATCH")
        txid_matches = matches

    has_commitment = False
    reserved = None
    if segwit_active:
        c = commitment_output(tx)
        if c is not None:
            has_commitment = True
            commitment_hash = c[1]

    if has_commitment:
        wit = tx["witness_items"]
        if len(wit) != 1 or len(wit[0]) != 1 or len(wit[0][0]) != 32:
            raise ProofError("BAD_WITNESS")
        reserved = wit[0][0]
    else:
        if tx["has_witness"]:
            raise ProofError("BAD_WITNESS")

    if fmt1:
        prev = -1
        for epos, wtxid, branch in entries:
            if epos <= prev:
                raise ProofError("BAD_ORDER")
            prev = epos
            if epos >= (1 << depth):
                raise ProofError("BAD_POSITION")
            if has_commitment:
                leaf = ZERO32 if epos == 0 else wtxid
                if epos == 0 and wtxid != coinbase_wtxid:
                    raise ProofError("BAD_LEAF")
                if sha256d(fold(leaf, branch, epos) + reserved) != commitment_hash:
                    raise ProofError("BAD_COMMITMENT")
            else:
                if epos == 0:
                    raise ProofError("BAD_POSITION")
                if fold(wtxid, branch, epos) != merkle_root:
                    raise ProofError("BAD_BRANCH")
        result_entries = [(p, w) for p, w, _ in entries]
    else:
        if version == -3 and not has_commitment:
            raise ProofError("BAD_VERSION")
        if version == -1 and has_commitment:
            raise ProofError("BAD_VERSION")
        if has_commitment:
            txc = wtxid_tree["tx_count"]
            h = len(coinbase_branch)
            root, matches = extract(txc, wtxid_tree["hashes"], wtxid_tree["flags"], h)
            if not matches:
                raise ProofError("BAD_MATCHES")
            if matches[0][0] == 0 and matches[0][1] != ZERO32:
                raise ProofError("BAD_MATCHES")
            if sha256d(root + reserved) != commitment_hash:
                raise ProofError("BAD_COMMITMENT")
            result_entries = [(p, coinbase_wtxid if p == 0 else w) for p, w in matches]
        else:
            if prove_coinbase == 0x00 and txid_matches == [(0, coinbase_txid)]:
                raise ProofError("BAD_MATCHES")
            result_entries = [(p, w) for p, w in txid_matches if p != 0]
            if prove_coinbase == 0x01:
                result_entries.append((0, coinbase_wtxid))
            result_entries.sort()

    return {
        "block_hash": sha256d(header),
        "has_witness_commitment": has_commitment,
        "coinbase_txid": coinbase_txid,
        "entries": result_entries,
    }
