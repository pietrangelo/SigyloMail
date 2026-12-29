"""Regenerates the vectors from the written layout, independently of the Rust code.

Run from this directory: python3 generate.py
"""
PREFIX, ROUTING, BLOCK, OVERHEAD = 8, 6144, 10216, 16

frame = bytes([1, 0, 0, 0]) + bytes([1, 2, 3, 4])            # version, flags, reserved, epoch
frame += bytes(i % 251 for i in range(ROUTING))
frame += bytes((i * 7 + 3) % 256 for i in range(BLOCK + OVERHEAD))
assert len(frame) == 16384

content = b"SigyloWire"
block = len(content).to_bytes(2, "big") + content + bytes(BLOCK - 2 - len(content))

for name, data in (("frame_v1", frame), ("padded_block_v1", block)):
    text = data.hex()
    with open(f"{name}.hex", "w") as out:
        out.writelines(text[i:i + 64] + "\n" for i in range(0, len(text), 64))
