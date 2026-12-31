"""Tests for WHSCL1 protocol parsing and auth."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import io
import json
import sys
import unittest
from unittest.mock import patch

MODULE_PATH = (
    Path(__file__).parents[1]
    / "custom_components"
    / "wyze_scale_ble"
    / "protocol.py"
)
SPEC = importlib.util.spec_from_file_location("wyze_scale_protocol", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
PROTOCOL = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = PROTOCOL
SPEC.loader.exec_module(PROTOCOL)

CLOUD_PATH = (
    Path(__file__).parents[1]
    / "custom_components"
    / "wyze_scale_ble"
    / "cloud.py"
)
CLOUD_SPEC = importlib.util.spec_from_file_location("wyze_scale_cloud", CLOUD_PATH)
assert CLOUD_SPEC is not None and CLOUD_SPEC.loader is not None
CLOUD = importlib.util.module_from_spec(CLOUD_SPEC)
sys.modules[CLOUD_SPEC.name] = CLOUD
CLOUD_SPEC.loader.exec_module(CLOUD)

CMD = PROTOCOL.CMD
FrameAssembler = PROTOCOL.FrameAssembler
MessageType = PROTOCOL.MessageType
build_frame = PROTOCOL.build_frame
decode_measurement_record = PROTOCOL.decode_measurement_record
decode_offline_records = PROTOCOL.decode_offline_records
parse_frame = PROTOCOL.parse_frame
xxtea2_decrypt = PROTOCOL.xxtea2_decrypt
xxtea2_encrypt = PROTOCOL.xxtea2_encrypt
WyzeCloudClient = CLOUD.WyzeCloudClient


class ProtocolTests(unittest.TestCase):
    def test_captured_a9fa_round_trip(self) -> None:
        """The A9FA frame from the public capture must reproduce byte-for-byte."""
        frame = build_frame(CMD.AUTH_R1, b"C3opMuKaTRF8qqnG", seq=1)
        self.assertEqual(
            frame.hex(), "b0140001a9fa43336f704d754b615452463871716e4722"
        )

    def test_captured_a9fb_parse(self) -> None:
        raw = bytes.fromhex(
            "a0380000a9fb634b2335336b565c5433473c54225b5e130257cc9c755e8d"
            "28ea50e9d7ec46a319559e462caa8e408b1800000000000000000000f7"
        )
        message = parse_frame(raw)
        self.assertIsNotNone(message)
        self.assertEqual(message.message_type, MessageType.AUTH_R2)
        self.assertEqual(len(message.data), 52)
        self.assertEqual(
            bytes(message.data[36:]), bytes.fromhex("2caa8e408b18" + "00" * 10)
        )

    def test_auth_ok_frame(self) -> None:
        message = parse_frame(bytes.fromhex("a0040000a9fda6"))
        self.assertIsNotNone(message)
        self.assertEqual(message.message_type, MessageType.AUTH_OK)

    def test_checksum_rejects_corrupted_frame(self) -> None:
        raw = bytearray(bytes.fromhex("a0060000a9401ddae0"))
        raw[-1] ^= 0xFF
        self.assertIsNone(parse_frame(bytes(raw)))

    def test_xxtea2_round_trip(self) -> None:
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        data = b"C3opMuKaTRF8qqnG"
        encrypted = xxtea2_encrypt(data, key)
        self.assertEqual(len(encrypted), 20)
        self.assertEqual(xxtea2_decrypt(encrypted, key), data)

    def test_live_weight(self) -> None:
        message = parse_frame(bytes.fromhex("a0060000a9401ddae0"))
        self.assertIsNotNone(message)
        self.assertEqual(message.message_type, MessageType.LIVE_WEIGHT)
        self.assertAlmostEqual(message.weight_kg, 76.42)
        self.assertFalse(message.stable)

    def test_stable_weight(self) -> None:
        message = parse_frame(bytes.fromhex("a0070000a9410021707b"))
        self.assertIsNotNone(message)
        self.assertEqual(message.message_type, MessageType.STABLE_WEIGHT)
        self.assertAlmostEqual(message.weight_kg, 85.60)
        self.assertTrue(message.stable)

    def test_completed_measurement(self) -> None:
        frame = bytes.fromhex(
            "a0280000a942000125130282022d021201f800011fc16274a57e"
            "01000601270274290204009100da441f60"
        )
        message = parse_frame(frame)
        self.assertIsNotNone(message)
        self.assertEqual(message.message_type, MessageType.MEASUREMENT)
        self.assertAlmostEqual(message.weight_kg, 94.91)
        self.assertTrue(message.stable)

    def test_fragment_reassembly(self) -> None:
        chunks = (
            bytes.fromhex("a0280000a94200011dda0283022f021501fd0001"),
            bytes.fromhex("1fc16274a3a50100060097026128026e00af00f7"),
            bytes.fromhex("5565a6"),
        )
        assembler = FrameAssembler()
        self.assertEqual(assembler.feed(chunks[0]), [])
        self.assertEqual(assembler.feed(chunks[1]), [])
        frames = assembler.feed(chunks[2])
        self.assertEqual(len(frames), 1)
        message = parse_frame(frames[0])
        self.assertIsNotNone(message)
        self.assertAlmostEqual(message.weight_kg, 76.42)

    def test_rejects_malformed_frame(self) -> None:
        self.assertIsNone(parse_frame(bytes.fromhex("a0060000a9401dda")))

    def test_offline_records_3_byte_header(self) -> None:
        """A931 payload with 3-byte header (00 00 <count8>) decodes all records."""
        sample_rec = bytes.fromhex(
            "0125130282022d021201f800011fc16274a57e"
            "01000601270274290204009100da441f"
        )
        assert len(sample_rec) == 35

        # Single record with 3-byte header
        single = decode_offline_records(b"\x00\x00\x01" + sample_rec)
        self.assertEqual(len(single), 1)
        self.assertAlmostEqual(single[0]["weight_kg"], 94.91)
        self.assertAlmostEqual(single[0]["body_fat_pct"], 29.5)

        # Multiple records + trailing byte (as observed on JA.SC2 hardware)
        multi = decode_offline_records(b"\x00\x00\x02" + sample_rec + sample_rec + b"\x01")
        self.assertEqual(len(multi), 2)
        self.assertAlmostEqual(multi[1]["weight_kg"], 94.91)

    def test_offline_records_4_byte_header(self) -> None:
        """A931 payload with 4-byte header (00 00 <count_be16>) still decodes."""
        sample_rec = bytes.fromhex(
            "0125130282022d021201f800011fc16274a57e"
            "01000601270274290204009100da441f"
        )
        single = decode_offline_records(b"\x00\x00\x00\x01" + sample_rec)
        self.assertEqual(len(single), 1)
        self.assertAlmostEqual(single[0]["weight_kg"], 94.91)

        multi = decode_offline_records(b"\x00\x00\x00\x02" + sample_rec + sample_rec)
        self.assertEqual(len(multi), 2)

    def test_offline_records_empty_frame(self) -> None:
        """Empty A931 end-of-history frame parses cleanly with no records."""
        message = parse_frame(bytes.fromhex("a0040000a931da"))
        self.assertIsNotNone(message)
        self.assertEqual(message.message_type, MessageType.OFFLINE_DATA)
        self.assertEqual(message.data, b"")
        self.assertEqual(decode_offline_records(message.data), [])


class CloudClientTests(unittest.TestCase):
    def test_find_scale_device_id_matches_jasc_and_jasc2(self) -> None:
        client = WyzeCloudClient("kid", "akey", "user@example.com", "pw")
        client._access_token = "tok"
        fake_response = {
            "code": "1",
            "data": {
                "device_list": [
                    {"product_type": "WyzeScale", "mac": "JA.SC2.2CAA8E001122"},
                    {"product_type": "WyzeScale", "mac": "JA.SC.2CAA8E334455"},
                ]
            },
        }

        class _FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with patch.object(
            CLOUD.urllib.request,
            "urlopen",
            side_effect=lambda *a, **kw: _FakeResp(json.dumps(fake_response).encode()),
        ):
            self.assertEqual(
                client.find_scale_device_id("2c:aa:8e:00:11:22"),
                "JA.SC2.2CAA8E001122",
            )
            self.assertEqual(
                client.find_scale_device_id("2C:AA:8E:33:44:55"),
                "JA.SC.2CAA8E334455",
            )
            self.assertIsNone(client.find_scale_device_id("2C:AA:8E:99:99:99"))


if __name__ == "__main__":
    unittest.main()
