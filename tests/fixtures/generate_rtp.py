"""Regenerates the RTP depacketisation fixtures next to this file.

Needs the pyezvizapi virtualenv of ezviz-desktop (the reference implementation):

    ../ezviz-desktop/.venv/bin/python tests/fixtures/generate_rtp.py

Per scenario `NAME`:
  NAME.rtp     RTP packets as the camera sends them (u32 big-endian length + body each)
  NAME.es      Annex B stream pyezvizapi produces from them (RtpVideoDepacketizer)
  NAME.es.dec  the same with the camera key applied per NAL (_decrypt_rtp_annexb), if encrypted
Key and media are synthetic.
"""

import pathlib
import random

from Crypto.Cipher import AES
from pyezvizapi.streaming.cloud.protocol import decrypt_hikvision_ps_video
from pyezvizapi.streaming.media.rtp import (
    RtpVideoDepacketizer,
    detect_rtp_video_codec,
    idmx_rtp_stream_descriptors,
    parse_rtp_packet,
    rtp_codec_payload_types,
    rtp_media_kind,
)

KEY = "synthetic-key-01"
OUT = pathlib.Path(__file__).parent
KEY16 = KEY.encode().ljust(16, b"\0")[:16]
START = b"\x00\x00\x00\x01"


def body(rng, n):
    return bytes(rng.randrange(1, 256) for _ in range(n))


def encrypt_nal(rng, header, size, clear_header):
    plain = header + body(rng, size)
    while True:
        n = min(4096, len(plain) - len(header)) // 16 * 16
        enc = plain[: len(header)] + AES.new(KEY16, AES.MODE_ECB).encrypt(plain[len(header) : len(header) + n]) + plain[len(header) + n :]
        if b"\x00\x00" not in enc[len(header) :]:
            return enc
        plain = header + body(rng, size)


def rtp(pt, seq, ts, marker, payload, ext=b""):
    first = 0x80 | (0x10 if ext else 0)
    head = bytes([first, pt | (0x80 if marker else 0)]) + (seq & 0xFFFF).to_bytes(2, "big")
    head += (ts & 0xFFFFFFFF).to_bytes(4, "big") + (0x11223344).to_bytes(4, "big")
    if ext:
        head += (0x4000).to_bytes(2, "big") + (len(ext) // 4).to_bytes(2, "big") + ext
    return head + payload


class Stream:
    def __init__(self, codec, seed, encrypted, descriptor, seq=65520):
        self.codec, self.rng, self.encrypted, self.descriptor = codec, random.Random(seed), encrypted, descriptor
        self.seq, self.ts, self.packets = seq, 1000, []

    def ext(self):
        if not self.descriptor:
            return b""
        stream_type = 0x1B if self.codec == "h264" else 0x24
        return bytes([0x45, 0x02, stream_type, 0x60])

    def add(self, payload, marker=False, ext=b""):
        self.packets.append(rtp(96, self.seq, self.ts, marker, payload, ext))
        self.seq += 1

    def nal(self, kind, size):
        hdr = {
            ("h264", "sps"): b"\x67", ("h264", "pps"): b"\x68", ("h264", "idr"): b"\x65", ("h264", "p"): b"\x41",
            ("hevc", "vps"): b"\x40\x01", ("hevc", "sps"): b"\x42\x01", ("hevc", "pps"): b"\x44\x01",
            ("hevc", "idr"): b"\x26\x01", ("hevc", "p"): b"\x02\x01",
        }[(self.codec, kind)]
        if self.encrypted:
            return encrypt_nal(self.rng, hdr, size, True)
        return hdr + body(self.rng, size)

    def fragment(self, nal, mtu, last, headerless=False):
        if self.codec == "h264":
            hdr, rest = nal[:1], nal[1:]
        else:
            hdr, rest = nal[:2], nal[2:]
        pieces = [rest[i : i + mtu] for i in range(0, len(rest), mtu)]
        for i, piece in enumerate(pieces):
            s, e = i == 0, i == len(pieces) - 1
            if self.codec == "h264":
                payload = bytes([(hdr[0] & 0xE0) | 28, (0x80 if s else 0) | (0x40 if e else 0) | (hdr[0] & 0x1F)]) + piece
            else:
                kind = (hdr[0] >> 1) & 0x3F
                phdr = bytes([(hdr[0] & 0x81) | (49 << 1), hdr[1]])
                if headerless and not s:
                    payload = phdr + piece
                else:
                    payload = phdr + bytes([(0x80 if s else 0) | (0x40 if e else 0) | kind]) + piece
            self.add(payload, marker=last and e, ext=self.ext() if len(self.packets) < 3 else b"")

    def aggregate(self, nals):
        if self.codec == "h264":
            payload = b"\x78" + b"".join(len(n).to_bytes(2, "big") + n for n in nals)
        else:
            payload = b"\x60\x01" + b"".join(len(n).to_bytes(2, "big") + n for n in nals)
        self.add(payload, ext=self.ext() if len(self.packets) < 3 else b"")

    def frame(self, nals, mtu=1100, headerless=False, params=False):
        if params:
            self.aggregate([n for n in nals[:-1]])
        for i, n in enumerate(nals[-1:] if params else nals):
            last = i == len(nals[-1:] if params else nals) - 1
            if len(n) <= mtu:
                self.add(n, marker=last, ext=self.ext() if len(self.packets) < 3 else b"")
            else:
                self.fragment(n, mtu, last, headerless)
        self.ts += 3600


def build(codec, seed, encrypted, descriptor, headerless=False, frames=8):
    s = Stream(codec, seed, encrypted, descriptor)
    params = ["sps", "pps"] if codec == "h264" else ["vps", "sps", "pps"]
    s.frame([s.nal(k, 40) for k in params] + [s.nal("idr", 3000)], params=True)
    for n in range(frames):
        s.frame([s.nal("p", 1500 if n % 2 else 300)], headerless=headerless and n == 3)
    s.frame([s.nal(k, 40) for k in params] + [s.nal("idr", 2500)], params=True)
    return s


def py_es(packets, key=None):
    pk = [parse_rtp_packet(p, idmx=True) for p in packets]
    descs = idmx_rtp_stream_descriptors(pk)
    codec = detect_rtp_video_codec(pk, stream_descriptors=descs)
    pts = rtp_codec_payload_types(descs, codec) if descs else None
    dep = RtpVideoDepacketizer(codec, allow_ezviz_headerless_hevc_fu=True)
    out = bytearray()
    for p in pk:
        if rtp_media_kind(p, stream_descriptors=descs) != "video" or (pts is not None and p.payload_type not in pts):
            continue
        for nal in dep.push(p):
            if not nal:
                continue
            annexb = START + nal
            if key:
                hs = 2 if codec == "hevc" else 1
                annexb = decrypt_hikvision_ps_video(b"\x00\x00\x01\xe0\x00\x00\x80\x00\x00" + annexb, key, nalu_header_size=hs)[9:]
            out += annexb
    return bytes(out), codec


def lossy(packets):
    p = list(packets)
    del p[2]  # lose the middle fragment of the fragmented IDR
    p.insert(4, p[3])  # duplicate a complete single-NAL packet
    p[10], p[11] = p[11], p[10]  # reorder: a single-NAL packet arrives late
    return p


SCENARIOS = {
    "rtp_h264_clear": lambda: build("h264", 11, False, False, frames=14).packets,
    "rtp_h264_enc": lambda: build("h264", 12, True, True, frames=14).packets,
    "rtp_hevc_idmx_enc": lambda: build("hevc", 13, True, True).packets,
    "rtp_hevc_nodesc_enc": lambda: build("hevc", 14, True, False, headerless=True, frames=30).packets,
    "rtp_h264_lossy": lambda: lossy(build("h264", 15, False, False, frames=14).packets),
}

for name, make in SCENARIOS.items():
    packets = make()
    (OUT / f"{name}.rtp").write_bytes(b"".join(len(p).to_bytes(4, "big") + p for p in packets))
    es, codec = py_es(packets)
    (OUT / f"{name}.es").write_bytes(es)
    if "enc" in name:
        (OUT / f"{name}.es.dec").write_bytes(py_es(packets, KEY)[0])
    print(name, codec, len(packets), len(es))
