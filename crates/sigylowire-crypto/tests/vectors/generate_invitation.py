"""Rebuilds the invitation vectors from the text of RFC 0001 (rfcs/0001-sigylowire-v0.1.md, §7.2),
independently of the Rust code. It needs only the standard library.

Run from this directory:
    python3 generate_invitation.py            writes invitation_v1.txt
    python3 generate_invitation.py --check    regenerates and compares

Format: one `name = hex` per line, lowercase, bytes in wire order. Lines starting with `#` and
empty lines carry no data. Names are unique. Numbers are u32, big-endian.

Inputs. Each is SHA-256 of its own name, as ASCII, unless said otherwise:
    inv, ra, conf
    IK_B, EK_B          public keys: here only bytes to hash, nobody knows a private half
    expiry              day 20029
    block               1636 bytes: 01 01 00 00, then SHA-256("block" | i) for i = 0, 1, ... as u32,
                        cut to size. Its ML-KEM key is not a valid one: nothing here uses it.

Outputs, where <mode> is `remote` (flags 00) or `in_person` (flags 01):
    <mode>.auth_hash
    <mode>.invitation   74 bytes, the last 4 are the checksum
    pinv                the PRK of the invitation flows
    card_digest         the hash in the reply card
    card                69 bytes, for the in-person invitation; the last 4 are the checksum
    in_person.oob_secret
    safety<i>.th        transcript_hash: SHA-256("safety" | k as u32), for the first k that gives
                        i = 0: any code; 1: a group below 100; 2: a first group below 10000
    safety<i>.t         the 60 bytes before the reduction
    safety<i>.digits    60 bytes, one per digit, each from 00 to 09
"""
import hashlib
import hmac
import sys

FILE = "invitation_v1.txt"
LABEL = b"SigyloWire/1/"
VERSION, REMOTE, IN_PERSON = b"\x01", b"\x00", b"\x01"
BLOCK = 1636


def sha256(data):
    return hashlib.sha256(data).digest()


def extract(salt, ikm):
    """RFC 5869, section 2.2."""
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk, info, length):
    """RFC 5869, section 2.3."""
    block, out, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def u32(number):
    return number.to_bytes(4, "big")


def make_block():
    body = b"".join(sha256(b"block" + u32(i)) for i in range(BLOCK // 32 + 1))
    return (bytes([1, 1, 0, 0]) + body)[:BLOCK]


def groups_of(t):
    return [int.from_bytes(t[5 * i:5 * i + 5], "big") % 100000 for i in range(12)]


def safety_bytes(th):
    return expand(th, LABEL + b"safety-code", 60)


def first_transcript(wanted):
    k = 0
    while not wanted(groups_of(safety_bytes(sha256(b"safety" + u32(k))))):
        k += 1
    return sha256(b"safety" + u32(k))


def vectors():
    inv, ra, conf, identity, ephemeral = (sha256(n) for n in (b"inv", b"ra", b"conf", b"IK_B", b"EK_B"))
    expiry, block = u32(20029), make_block()
    out = {"inv": inv, "ra": ra, "conf": conf, "IK_B": identity, "EK_B": ephemeral}
    out |= {"expiry": expiry, "block": block}

    for mode, flags in (("remote", REMOTE), ("in_person", IN_PERSON)):
        auth_hash = sha256(LABEL + b"invite-auth" + VERSION + flags + expiry + ra + block)
        head = VERSION + flags + expiry + inv + auth_hash
        assert len(head) == 70
        out |= {f"{mode}.auth_hash": auth_hash, f"{mode}.invitation": head + sha256(head)[:4]}

    out["pinv"] = extract(LABEL + b"invite", inv)
    out["card_digest"] = sha256(LABEL + b"reply-card" + identity + ephemeral)
    head = VERSION + conf + out["card_digest"]
    assert len(head) == 65
    out["card"] = head + sha256(head + out["in_person.auth_hash"])[:4]
    out["in_person.oob_secret"] = extract(inv, conf)

    wanted = (lambda g: True, lambda g: min(g) < 100, lambda g: g[0] < 10000)
    for i, test in enumerate(wanted):
        th = first_transcript(test)
        t = safety_bytes(th)
        digits = "".join(f"{group:05}" for group in groups_of(t))
        assert len(digits) == 60
        out |= {f"safety{i}.th": th, f"safety{i}.t": t, f"safety{i}.digits": bytes(map(int, digits))}
    return out


def render():
    lines = ["# Invitation, reply card and safety code, RFC 0001, section 7.2",
             "# Written by generate_invitation.py, which documents the format. Do not edit."]
    return "\n".join(lines + [f"{name} = {value.hex()}" for name, value in vectors().items()]) + "\n"


if __name__ == "__main__":
    # RFC 5869, appendix A.1.
    PRK = extract(bytes(range(13)), b"\x0b" * 22)
    assert PRK.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    assert expand(PRK, bytes(range(0xF0, 0xFA)), 42).hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    if sys.argv[1:] == ["--check"]:
        with open(FILE, encoding="ascii") as saved:
            assert saved.read() == render(), f"{FILE} differs"
        print(f"{FILE}: ok")
    else:
        with open(FILE, "w", encoding="ascii", newline="\n") as saved:
            saved.write(render())
