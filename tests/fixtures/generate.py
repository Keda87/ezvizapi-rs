"""Regenerates the MPEG-PS decrypt fixtures next to this file.

Needs the pyezvizapi virtualenv of ezviz-desktop (the reference implementation):

    ../ezviz-desktop/.venv/bin/python tests/fixtures/generate.py

Writes, per scenario `NAME`:
  NAME.enc.ps      encrypted capture (input)
  NAME.plain.ps    the clear capture it was built from
  NAME.py.ps       Python's decrypt_hikvision_ps_video(enc, KEY, nalu_header_size=None)
  NAME.stream.ps   Python's buffered stream decryptor fed in CHUNK-byte pieces
  hevc.trunc.ps    the same for the hevc capture cut 37 bytes short
and manifest.json with the detected NAL header size per scenario.
The key and all media are synthetic.
"""

import json
import pathlib
import random

from Crypto.Cipher import AES
from pyezvizapi.cli.main import _BufferedStreamPayloadDecryptor
from pyezvizapi.streaming.cloud.protocol import (
    decrypt_hikvision_ps_video,
    detect_hikvision_ps_video_nalu_header_size,
)

KEY = "synthetic-key-01"
CHUNK = 1000
OUT = pathlib.Path(__file__).parent
PACK = bytes.fromhex("000001ba44000400040101" + "89c3f8")


def pts_bytes(pts):
    return bytes(
        [
            0x20 | ((pts >> 30) & 7) << 1 | 1,
            (pts >> 22) & 0xFF,
            ((pts >> 15) & 0x7F) << 1 | 1,
            (pts >> 7) & 0xFF,
            (pts & 0x7F) << 1 | 1,
        ]
    )


def video_pes(payload, pts=None, length=None):
    if pts is not None:
        head = bytes([0x84, 0x80, 5]) + pts_bytes(pts)
    else:
        head = bytes([0x80, 0x00, 0x00])
    size = len(head) + len(payload) if length is None else length
    return b"\x00\x00\x01\xe0" + size.to_bytes(2, "big") + head + payload


def audio_pes(rng):
    payload = bytes(rng.randrange(1, 256) for _ in range(160))
    return b"\x00\x00\x01\xc0" + (3 + len(payload)).to_bytes(2, "big") + b"\x80\x00\x00" + payload


def body(rng, n):
    return bytes(rng.randrange(1, 256) for _ in range(n))


def encrypt_prefix(key16, data, start):
    """Encrypts whole blocks of the first 4096 bytes of data[start:]."""
    n = min(4096, len(data) - start) // 16 * 16
    cipher = AES.new(key16, AES.MODE_ECB)
    return data[:start] + cipher.encrypt(data[start : start + n]) + data[start + n :]


class Builder:
    def __init__(self, seed, header, codec):
        self.rng = random.Random(seed)
        self.header = header  # clear NAL header bytes kept (0, 1, 2)
        self.codec = codec
        self.key16 = KEY.encode().ljust(16, b"\0")[:16]
        self.plain = bytearray()
        self.enc = bytearray()

    def nal(self, kind, size, long_start=True):
        """(plain, encrypted) Annex B NAL; `size` is the body size after the header."""
        sc = b"\x00\x00\x00\x01" if long_start else b"\x00\x00\x01"
        hdr = {
            ("hevc", "vps"): b"\x40\x01", ("hevc", "sps"): b"\x42\x01", ("hevc", "pps"): b"\x44\x01",
            ("hevc", "idr"): b"\x26\x01", ("hevc", "p"): b"\x02\x01",
            ("h264", "sps"): b"\x67", ("h264", "pps"): b"\x68",
            ("h264", "idr"): b"\x65", ("h264", "p"): b"\x41",
        }[(self.codec, kind)]
        clear_header_len = len(hdr) if self.header else 0
        plain = hdr + body(self.rng, size)
        # A PPS shorter than one block stays clear in the encrypted-header mode.
        if self.header == 0 and kind == "pps" and len(plain) < 16:
            return sc + plain, sc + plain
        while True:
            enc = encrypt_prefix(self.key16, plain, clear_header_len)
            tail = enc[clear_header_len:]
            if b"\x00\x00\x00" not in tail and b"\x00\x00\x01" not in tail:
                return sc + plain, sc + enc
            plain = hdr + body(self.rng, size)

    def au(self, nals, pes_size, pts, audio=False, caps=False, zero_len=False):
        """One access unit: pack header, then NAL bytes split into PES packets."""
        plain = b"".join(n[0] for n in nals)
        enc = b"".join(n[1] for n in nals)
        self.plain += PACK
        self.enc += PACK
        first = True
        for i in range(0, len(enc), pes_size):
            piece_e, piece_p = enc[i : i + pes_size], plain[i : i + pes_size]
            length = None
            if zero_len:
                length = 0
            elif caps and first:
                length = 3 + 5 + 100  # advertises less than the real payload
            self.enc += video_pes(piece_e, pts if first else None, length)
            self.plain += video_pes(piece_p, pts if first else None, length)
            first = False
        if audio:
            a = audio_pes(self.rng)
            self.enc += a
            self.plain += a


def scenario_hevc(rng_seed=1):
    b = Builder(rng_seed, 2, "hevc")
    pts = 90000
    for n in range(3):
        nals = [b.nal("vps", 24), b.nal("sps", 60), b.nal("pps", 12), b.nal("idr", 9000)] if n == 0 else [
            b.nal("p", 5000 if n == 1 else 300, long_start=False)
        ]
        b.au(nals, 3001, pts, audio=True)
        pts += 3600
    return b


def scenario_h264(rng_seed=2):
    b = Builder(rng_seed, 1, "h264")
    pts = 180000
    for n in range(3):
        nals = [b.nal("sps", 30), b.nal("pps", 6), b.nal("idr", 7000)] if n == 0 else [b.nal("p", 4200 - 3500 * (n == 2))]
        b.au(nals, 2500, pts, audio=True)
        pts += 3600
    return b


def scenario_hevc_no_audio(rng_seed=3):
    b = Builder(rng_seed, 2, "hevc")
    pts = 1000
    for n in range(6):
        nals = [b.nal("vps", 24), b.nal("sps", 60), b.nal("pps", 12), b.nal("idr", 14000)] if n % 4 == 0 else [b.nal("p", 12000, long_start=False)]
        b.au(nals, 4000, pts)
        pts += 3600
    return b


def scenario_h264_encrypted_header(rng_seed=4):
    b = Builder(rng_seed, 0, "h264")
    pts = 5000
    for n in range(3):
        nals = [b.nal("sps", 30), b.nal("pps", 6), b.nal("idr", 6000)] if n == 0 else [b.nal("p", 4500)]
        b.au(nals, 2800, pts, audio=True)
        pts += 3600
    return b


def scenario_h264_encrypted_header_no_audio(rng_seed=7):
    b = Builder(rng_seed, 0, "h264")
    pts = 9000
    for n in range(6):
        nals = [b.nal("sps", 30), b.nal("pps", 6), b.nal("idr", 14000)] if n % 3 == 0 else [b.nal("p", 12000)]
        b.au(nals, 4000, pts)
        pts += 3600
    return b


def scenario_hevc_capped_pes(rng_seed=5):
    b = Builder(rng_seed, 2, "hevc")
    pts = 777
    for n in range(3):
        nals = [b.nal("vps", 24), b.nal("sps", 60), b.nal("pps", 12), b.nal("idr", 5000)] if n == 0 else [b.nal("p", 3000, long_start=False)]
        b.au(nals, 100000, pts, caps=True)
        pts += 3600
    return b


def scenario_hevc_zero_length_pes(rng_seed=6):
    b = Builder(rng_seed, 2, "hevc")
    pts = 4242
    for n in range(3):
        nals = [b.nal("vps", 24), b.nal("sps", 60), b.nal("pps", 12), b.nal("idr", 5000)] if n == 0 else [b.nal("p", 3000, long_start=False)]
        b.au(nals, 100000, pts, zero_len=True)
        pts += 3600
    return b


SCENARIOS = {
    "hevc": scenario_hevc,
    "h264": scenario_h264,
    "hevc_no_audio": scenario_hevc_no_audio,
    "h264_encrypted_header": scenario_h264_encrypted_header,
    "h264_encrypted_header_no_audio": scenario_h264_encrypted_header_no_audio,
    "hevc_capped_pes": scenario_hevc_capped_pes,
    "hevc_zero_length_pes": scenario_hevc_zero_length_pes,
}


def stream_decrypt(enc):
    decryptor = _BufferedStreamPayloadDecryptor(KEY, codec="auto")
    out = bytearray()
    for i in range(0, len(enc), CHUNK):
        out += decryptor(enc[i : i + CHUNK])
    out += decryptor.flush()
    return bytes(out)


manifest = {}
for name, make in SCENARIOS.items():
    b = make()
    enc, plain = bytes(b.enc), bytes(b.plain)
    (OUT / f"{name}.enc.ps").write_bytes(enc)
    (OUT / f"{name}.plain.ps").write_bytes(plain)
    (OUT / f"{name}.py.ps").write_bytes(decrypt_hikvision_ps_video(enc, KEY, nalu_header_size=None))
    (OUT / f"{name}.stream.ps").write_bytes(stream_decrypt(enc))
    if name == "hevc":
        (OUT / "hevc.trunc.ps").write_bytes(stream_decrypt(enc[:-37]))
    manifest[name] = {
        "detected": detect_hikvision_ps_video_nalu_header_size(enc, KEY, default=None),
        "size": len(enc),
    }
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
print(manifest)
