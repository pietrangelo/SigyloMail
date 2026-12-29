"""Rebuilds the vectors from the written wire format, independently of the Rust code.

Run from this directory: python3 generate.py
"""
DEST, HEADER, PAYLOAD, BLOB_PLAINTEXT = 32, 4768, 11576, 6104

frame = bytes([1, 1, 1, 0]) + bytes([1, 2, 3, 4])            # version, MIX, suite, flags, epoch
frame += bytes(range(0xA0, 0xA0 + DEST))
frame += bytes(i % 251 for i in range(HEADER))
frame += bytes((i * 7 + 3) % 256 for i in range(PAYLOAD))
assert len(frame) == 16384

content = b"SigyloWire"
block = len(content).to_bytes(2, "big") + content + bytes(BLOB_PLAINTEXT - 2 - len(content))

for name, data in (("frame_v1", frame), ("padded_block_v1", block)):
    text = data.hex()
    with open(f"{name}.hex", "w") as out:
        out.writelines(text[i:i + 64] + "\n" for i in range(0, len(text), 64))
