"""Rebuilds the vectors from the text of RFC 0001 (sections 6.2 to 6.5), independently of the Rust code.

Run from this directory, in a virtual environment kept outside the repository:
    python3 -m venv /tmp/v && /tmp/v/bin/pip install kyber-py==1.2.0 cryptography==51.0.1
    /tmp/v/bin/python generate.py

Inputs, copied from their publishers (each file names its source):
    xwing_draft11.json      official X-Wing vectors, draft 11, Appendix C
    lioness_published.json  test vector of the `lioness` crate 0.1.2 (ChaCha20 + BLAKE2b)
The X-Wing and LIONESS code below must reproduce them, or nothing is written.

Outputs, all in one format: one `name = hex` per line, lowercase, bytes in wire order.
Lines starting with `#` and empty lines carry no data. Names are unique within a file.
    xwing_draft11.txt       <i>.{seed,eseed,pk,ct,ss} for i = 1..3
    lioness_published.txt   key, input, output
    layered_frame_v1.txt    one request frame, built and then opened at the four hops:
        prefix              frame[0..8]: version, MIX, suite, flags, epoch
        cell                the request cell (11560 bytes), as the edge must recover it
        frame               the complete 16384 bytes sent to the first hop
        hop<j>.seed         32-byte X-Wing private key of the node at position j = 1..4
        hop<j>.pk           its public key
        hop<j>.id           its NodeId
        hop<j>.eseed        64-byte encapsulation randomness (ML-KEM m, then X25519 ek);
                            a builder draws them for j = 4, 3, 2, 1, see `draws`
        hop<j>.routing      the 40 bytes the node must read
        hop<j>.ct_sha256    SHA-256 of ct_j
        hop<j>.ss .prk .kh .ke .km .rt      secrets of section 6.2
        hop<j>.kp_sha256    SHA-256 of the 192-byte kp
        hop<j>.header_sha256    SHA-256 of layer j+1, the meaningful header after opening:
                            (4 - j) * 1192 bytes, so the empty string for j = 4
        hop<j>.payload_sha256   SHA-256 of the 11576-byte payload after opening
        draws               the four eseeds in the order a builder draws them

The filler is not in the vector. A real node overwrites the j * 1192 bytes after the
meaningful header with its own randomness, so hops 2..4 receive bytes nobody can predict.
No key, tag or MAC covers them: to open hops 2..4 any filler gives the values above.

    reply_v1.txt            one SURB, the response sent with it, the opening at the client.
                            Positions 1..3 are the mixes of the return route, 4 the return gateway:
        epoch               4 bytes, the epoch of the SURB
        session_id          16 bytes, already agreed with the return gateway
        surb_id             16 bytes, drawn by the client
        ks                  32 bytes, drawn by the client
        draws               everything a builder draws, in this order: surb_id, ks,
                            then the 64-byte eseeds for j = 4, 3, 2, 1
        surb                the 4836 bytes of section 6.5
        cell                the response cell (11560 bytes): OK to a FETCH, with its blob
        frame               the complete MIX frame the mailbox sends to the first hop
        hop<j>.seed .pk .id .eseed      inputs, as in layered_frame_v1.txt
        hop<j>.routing      the 40 bytes the node must read
        hop<j>.rt           its replay tag
        hop<j>.kp_sha256    SHA-256 of the 192-byte kp
        hop<j>.payload_sha256   SHA-256 of the 11576-byte payload after the node's Dec
        delivered           the payload the gateway puts in the DELIVER frame, whole
        inner               the block the client opens: 16 zeros, then the cell (11576 bytes)

The header of the DELIVER frame is random too, so that frame is not in the vector:
only `delivered` is, at offset 4808, after the prefix 01040100, `epoch` and `surb_id`.
"""
import hashlib
import hmac
import json

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from kyber_py.ml_kem import ML_KEM_768

FRAME, HEADER, LAYER, PAYLOAD, CELL, HOPS = 16384, 4768, 1192, 11576, 11560, 4
SURB, BLOB = 4836, 6144
FORWARD, TO_MAILBOX, TO_CLIENT, DEPOSIT, FETCH, RESPONSE = 1, 2, 3, 1, 2, 0x80
MAX_TOTAL_DELAY_MS = 540_000
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")


def sha256(data):
    return hashlib.sha256(data).digest()


def mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def xor(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))


def stream(key, length):
    """RFC 8439 keystream; the library takes counter (4, little-endian) | nonce (12)."""
    return Cipher(algorithms.ChaCha20(key, bytes(16)), mode=None).encryptor().update(bytes(length))


def expand(prk, info, length):
    """RFC 5869, section 2.3."""
    block, out = b"", b""
    for counter in range(1, -(-length // 32) + 1):
        block = mac(prk, block + info + bytes([counter]))
        out += block
    return out[:length]


# X-Wing, draft 11, section 5.

def xwing_expand(seed):
    expanded = hashlib.shake_256(seed).digest(96)
    ek_m, dk_m = ML_KEM_768.key_derive(expanded[:64])
    sk_x = X25519PrivateKey.from_private_bytes(expanded[64:])
    return ek_m, dk_m, sk_x, sk_x.public_key().public_bytes_raw()


def xwing_public_key(seed):
    ek_m, _, _, pk_x = xwing_expand(seed)
    return ek_m + pk_x


def xwing_combine(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encapsulate(pk, eseed):
    ek_m, pk_x = pk[:1184], pk[1184:]
    ephemeral = X25519PrivateKey.from_private_bytes(eseed[32:])
    ct_x = ephemeral.public_key().public_bytes_raw()
    ss_x = ephemeral.exchange(X25519PublicKey.from_public_bytes(pk_x))
    ss_m, ct_m = ML_KEM_768._encaps_internal(ek_m, eseed[:32])
    return ct_m + ct_x, xwing_combine(ss_m, ss_x, ct_x, pk_x)


def xwing_decapsulate(seed, ct):
    _, dk_m, sk_x, pk_x = xwing_expand(seed)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_x = sk_x.exchange(X25519PublicKey.from_public_bytes(ct_x))
    return xwing_combine(ML_KEM_768.decaps(dk_m, ct_m), ss_x, ct_x, pk_x)


# LIONESS, RFC 0001 section 6.3.

def lioness(key, block, decrypt=False):
    k1, k2, k3, k4 = key[:32], key[32:96], key[96:128], key[128:]
    left, right = block[:32], block[32:]
    rounds = [("stream", k1), ("hash", k2), ("stream", k3), ("hash", k4)]
    for kind, k in reversed(rounds) if decrypt else rounds:
        if kind == "stream":
            right = xor(right, stream(xor(left, k), len(right)))
        else:
            left = xor(left, hashlib.blake2b(right, key=k, digest_size=32).digest())
    return left + right


# The layered frame, RFC 0001 sections 6.2 and 6.3.

def layer_secrets(ss, prefix, node_id, j, ct):
    prk = mac(b"SigyloWire/1/layer", ss)
    ctx = prefix + node_id + bytes([j]) + sha256(ct)
    kh = expand(prk, b"header" + ctx, 32)
    return {
        "ss": ss,
        "prk": prk,
        "kh": kh,
        "ke": expand(kh, b"enc", 32),
        "km": expand(kh, b"mac", 32),
        "kp": expand(prk, b"payload" + ctx, 192),
        "rt": expand(prk, b"replay" + ctx, 32),
    }


def build_header(prefix, hops):
    """The four layers, and the payload key of every position."""
    layer, payload_keys = b"", {}
    for j in range(HOPS, 0, -1):
        hop = hops[j]
        ct, ss = xwing_encapsulate(hop["pk"], hop["eseed"])
        keys = layer_secrets(ss, prefix, hop["id"], j, ct)
        body = hop["routing"] + layer
        sealed = xor(body, stream(keys["ke"], len(body)))
        layer = ct + sealed + mac(keys["km"], prefix + ct + sealed)
        assert len(layer) == (5 - j) * LAYER
        payload_keys[j] = keys["kp"]
    return layer, payload_keys


def wrap(payload_keys, payload):
    """Enc(kp_1, Enc(kp_2, Enc(kp_3, Enc(kp_4, payload))))."""
    for j in range(HOPS, 0, -1):
        payload = lioness(payload_keys[j], payload)
    return payload


def build(prefix, hops, cell):
    header, payload_keys = build_header(prefix, hops)
    return prefix + hops[1]["id"] + header + wrap(payload_keys, bytes(16) + cell)


def open_at(j, seed, node_id, frame):
    """What the node at position j learns: its keys, its routing, the next layer, the payload."""
    prefix, header, payload = frame[:8], frame[40:40 + HEADER], frame[40 + HEADER:]
    layer = header[:(5 - j) * LAYER]
    ct, sealed, tag = layer[:1120], layer[1120:-32], layer[-32:]
    keys = layer_secrets(xwing_decapsulate(seed, ct), prefix, node_id, j, ct)
    assert hmac.compare_digest(tag, mac(keys["km"], prefix + ct + sealed))
    body = xor(sealed, stream(keys["ke"], len(sealed)))
    return ct, keys, body[:40], body[40:], lioness(keys["kp"], payload, decrypt=True)


def write(name, title, values):
    with open(name, "w", encoding="ascii", newline="\n") as out:
        out.write(f"# {title}\n# Written by generate.py, which documents the format. Do not edit.\n")
        out.writelines(f"{key} = {value.hex()}\n" for key, value in values.items())


def published_xwing():
    with open("xwing_draft11.json", encoding="utf-8") as source:
        vectors = json.load(source)["vectors"]
    values = {}
    for i, raw in enumerate(vectors, 1):
        v = {name: bytes.fromhex(text) for name, text in raw.items()}
        assert v["sk"] == v["seed"]
        assert xwing_public_key(v["seed"]) == v["pk"]
        assert xwing_encapsulate(v["pk"], v["eseed"]) == (v["ct"], v["ss"])
        assert xwing_decapsulate(v["seed"], v["ct"]) == v["ss"]
        values |= {f"{i}.{name}": v[name] for name in ("seed", "eseed", "pk", "ct", "ss")}
    return values


def published_lioness():
    with open("lioness_published.json", encoding="utf-8") as source:
        raw = json.load(source)
    v = {name: bytes.fromhex(raw[name]) for name in ("key", "input", "output")}
    assert lioness(v["key"], v["input"]) == v["output"]
    assert lioness(v["key"], v["output"], decrypt=True) == v["input"]
    return v


def request_cell(epoch):
    """DEPOSIT, three reserved zeros, the epoch of the SURB, then a pattern of period 251 to the end.

    The SURB has the epoch of its request frame (SW-021), or the mailbox refuses it (SW-047).
    The pattern makes a misplaced byte visible. After the epoch, neither SURB nor DEPOSIT is well-formed.
    """
    pattern = bytes((i * 7 + 3) % 251 for i in range(CELL - 4))
    return bytes([DEPOSIT, 0, 0, 0]) + epoch.to_bytes(4, "big") + pattern[4:]


def mix_prefix(epoch):
    return bytes([1, 1, 1, 0]) + epoch.to_bytes(4, "big")


def route(first_seed, first_id, label, delays, last_routing):
    """Four nodes with fixed keys, and the routing that crosses them."""
    assert sum(delays.values()) == MAX_TOTAL_DELAY_MS  # SW-084: the longest route a client may build
    hops = {}
    for j in range(1, HOPS + 1):
        start = first_seed + 0x20 * (j - 1)
        seed = bytes(range(start, start + 0x20))
        hops[j] = {
            "seed": seed,
            "pk": xwing_public_key(seed),
            "id": bytes([first_id + j]) * 31 + bytes([j]),
            "eseed": sha256(label + b" kem" + bytes([j])) + sha256(label + b" x25519" + bytes([j])),
        }
    for j, delay in delays.items():
        hops[j]["routing"] = bytes([FORWARD, 0, 0, 0]) + delay.to_bytes(4, "big") + hops[j + 1]["id"]
    hops[HOPS]["routing"] = last_routing
    assert all(len(hop["routing"]) == 40 for hop in hops.values())
    return hops


def next_frame(j, prefix, routing, inner, payload):
    filler = bytes([0xF0 + j]) * (j * LAYER)  # any value: no later hop reads it
    return prefix + routing[8:] + inner + filler + payload


def layered_frame():
    epoch = 0x01020304
    prefix = mix_prefix(epoch)
    delays = {1: 1, 2: 60_000, 3: 479_999}
    hops = route(0x00, 0xA0, b"eseed", delays, bytes([TO_MAILBOX]) + bytes(39))

    cell = request_cell(epoch)
    frame = build(prefix, hops, cell)
    assert len(frame) == FRAME and len(cell) == CELL
    values = {"prefix": prefix, "cell": cell, "frame": frame}
    values["draws"] = b"".join(hops[j]["eseed"] for j in range(HOPS, 0, -1))

    received = frame
    for j, hop in hops.items():
        assert received[8:40] == hop["id"]
        ct, keys, routing, inner, payload = open_at(j, hop["seed"], hop["id"], received)
        assert routing == hop["routing"] and len(payload) == PAYLOAD
        opened = keys | {
            "ct_sha256": sha256(ct),
            "kp_sha256": sha256(keys["kp"]),
            "header_sha256": sha256(inner),
            "payload_sha256": sha256(payload),
        }
        del opened["kp"]
        values |= {f"hop{j}.{name}": value for name, value in (hop | opened).items()}
        received = next_frame(j, prefix, routing, inner, payload)
    assert payload == bytes(16) + cell
    return values


# The SURB and its response, RFC 0001 section 6.5.

def response_cell():
    """A valid OK to a FETCH (sections 6.4 and 8.2): the blob, then zeros.

    The blob is a pattern of period 241, which makes a misplaced byte visible. It is not real ciphertext.
    """
    blob = bytes((i * 11 + 5) % 241 for i in range(BLOB))
    return (bytes([FETCH | RESPONSE, 0, 0, 0]) + blob).ljust(CELL, b"\0")


def response_key(ks):
    return expand(ks, b"SigyloWire/1/surb", 192)


def respond(surb, cell):
    """What the mailbox does: it knows the SURB and the cell, nothing else."""
    epoch, first_hop, header, ks = surb[:4], surb[4:36], surb[36:4804], surb[4804:]
    sent = lioness(response_key(ks), bytes(16) + cell)
    return mix_prefix(int.from_bytes(epoch, "big")) + first_hop + header + sent


def reply():
    epoch = 0x0A0B0C0D
    prefix = mix_prefix(epoch)
    session_id = sha256(b"session_id")[:16]
    surb_id = sha256(b"surb_id")[:16]
    ks = sha256(b"ks")
    delays = {1: 479_998, 2: 2, 3: 60_000}
    hops = route(0x80, 0xB0, b"reply eseed", delays, bytes([TO_CLIENT]) + bytes(7) + session_id + surb_id)

    header, payload_keys = build_header(prefix, hops)
    surb = prefix[4:] + hops[1]["id"] + header + ks
    cell = response_cell()
    frame = respond(surb, cell)
    assert len(surb) == SURB and len(cell) == CELL and len(frame) == FRAME
    values = {
        "epoch": prefix[4:],
        "session_id": session_id,
        "surb_id": surb_id,
        "ks": ks,
        "draws": surb_id + ks + b"".join(hops[j]["eseed"] for j in range(HOPS, 0, -1)),
        "surb": surb,
        "cell": cell,
        "frame": frame,
    }

    received = frame
    for j, hop in hops.items():
        assert received[8:40] == hop["id"]
        _, keys, routing, inner, payload = open_at(j, hop["seed"], hop["id"], received)
        assert routing == hop["routing"] and len(payload) == PAYLOAD
        assert keys["kp"] == payload_keys[j]
        opened = {"rt": keys["rt"], "kp_sha256": sha256(keys["kp"]), "payload_sha256": sha256(payload)}
        values |= {f"hop{j}.{name}": value for name, value in (hop | opened).items()}
        received = next_frame(j, prefix, routing, inner, payload)
    assert routing[8:24] == session_id and routing[24:] == surb_id
    assert payload[:16] != bytes(16)  # the gateway sees no zeros, and must not look for them

    # The client: from what it kept (ks and the four kp) and from what it receives.
    opened = lioness(response_key(ks), wrap(payload_keys, payload), decrypt=True)
    assert hmac.compare_digest(opened[:16], bytes(16)) and opened[16:] == cell
    return values | {"delivered": payload, "inner": opened}


if __name__ == "__main__":
    xwing, wide_block = published_xwing(), published_lioness()
    write("xwing_draft11.txt", "X-Wing draft 11, Appendix C; source in xwing_draft11.json", xwing)
    write("lioness_published.txt", "LIONESS, crate lioness 0.1.2; source in lioness_published.json", wide_block)
    request, response = layered_frame(), reply()
    write("layered_frame_v1.txt", "RFC 0001 v0.1: one DEPOSIT request over four hops", request)
    write("reply_v1.txt", "RFC 0001 v0.1: one SURB and the FETCH response sent with it", response)
