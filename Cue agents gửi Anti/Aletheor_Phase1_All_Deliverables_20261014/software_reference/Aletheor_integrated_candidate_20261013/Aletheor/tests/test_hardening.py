from __future__ import annotations
import asyncio
import io
import json
import os
import sqlite3
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
import wave
import zlib
from pathlib import Path
from unittest.mock import AsyncMock, patch
from fastapi import HTTPException

from PIL import Image

from services import osint_service, nlp_service, cv_service, audio_service, scorer
from database import db


class URLLocalOnlyTests(unittest.TestCase):
    def test_url_inspection_performs_no_socket_or_network_io(self):
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS attempted")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("socket attempted")):
            result = osint_service.inspect_url("https://example.org:443/path")
        self.assertEqual(result["evidence"]["network_requests"], 0)
        self.assertEqual(result["evidence"]["tls"]["status"], "not_checked")
        self.assertIn("chưa được xác minh", result["evidence"]["scope_note"])
        self.assertEqual(result["evidence"]["coverage"]["measured_axes"], ["social_engineering"])

    def test_only_standard_scheme_ports_are_accepted(self):
        for url in ("ftp://example.org", "https://example.org:8443", "http://example.org:443", "https://example.org:80"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                osint_service.inspect_url(url)
        self.assertEqual(osint_service.inspect_url("http://example.org:80")["evidence"]["scheme"], "http")

    def test_private_and_special_ip_literals_are_refused(self):
        for url in ("http://127.0.0.1", "http://169.254.169.254", "https://[::1]/", "http://192.0.2.1"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                osint_service.inspect_url(url)


class ScoringCoverageTests(unittest.TestCase):
    @staticmethod
    def _evidence(statuses=None, confidence="high"):
        statuses = statuses or {}
        signals = {}
        for signal in scorer.REQUIRED_SIGNALS:
            status = statuses.get(signal, "CHECKED_CLEAR")
            signals[signal] = {
                "status": status,
                "source": "test_fixture",
                "reason": f"fixture: {status}",
                "confidence": confidence if status in {"CHECKED_CLEAR", "OBSERVED_RISK"} else "unknown",
            }
        return {"signals": signals, "coverage": {"errors": {}}}

    @staticmethod
    def _metrics(points=100):
        return {axis: points for axis in scorer.REQUIRED_AXES}

    def test_each_required_signal_missing_forces_insufficient_data(self):
        for signal in scorer.REQUIRED_SIGNALS:
            with self.subTest(missing=signal):
                evidence = self._evidence({signal: "UNKNOWN"})
                result = scorer.score_result("test", self._metrics(), [], evidence)
                self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
                self.assertIn(signal, result["evidence"]["coverage"]["unknown_signals"])

    def test_each_required_signal_error_forces_insufficient_data(self):
        for signal in scorer.REQUIRED_SIGNALS:
            with self.subTest(error=signal):
                evidence = self._evidence()
                evidence["coverage"]["errors"] = {signal: "mock_failure"}
                result = scorer.score_result("test", self._metrics(), [], evidence)
                self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
                self.assertEqual(result["evidence"]["coverage"]["errors"][signal], "mock_failure")

    def test_legacy_missing_tls_age_content_and_social_errors_fail_closed(self):
        aliases = {"domain_age": "domain_age", "tls": "infrastructure",
                   "content": "code_behavior", "social_engineering": "social_engineering"}
        for signal, legacy_axis in aliases.items():
            with self.subTest(signal=signal, legacy_axis=legacy_axis):
                evidence = self._evidence()
                evidence["coverage"]["errors"] = {legacy_axis: "evidence_missing"}
                result = scorer.score_result("test", self._metrics(), [], evidence)
                self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
                self.assertEqual(result["evidence"]["signals"][signal]["status"], "UNKNOWN")

    def test_79_candidate_with_unknown_content_hides_overall_score_and_metric(self):
        result = scorer.score_result("test", self._metrics(79), [],
                                     self._evidence({"content": "UNKNOWN"}))
        self.assertIsNone(result["trust_score"])
        self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
        self.assertIsNone(result["radar_metrics"]["code_behavior"])
        self.assertEqual(result["evidence"]["signals"]["content"]["status"], "UNKNOWN")
        self.assertIn("Trust Score được ẩn", result["summary"])

    def test_tls_observed_risk_string_survives_and_creates_flag_without_metric_provenance(self):
        evidence = self._evidence()
        evidence["signals"]["tls"] = "OBSERVED_RISK"
        evidence["coverage"]["required_signals"] = [signal for signal in scorer.REQUIRED_SIGNALS
                                                     if signal != "tls"]
        result = scorer.score_result("test", self._metrics(100), [], evidence)
        self.assertEqual(result["evidence"]["signals"]["tls"]["status"], "OBSERVED_RISK")
        self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
        self.assertIsNone(result["trust_score"])
        self.assertIsNone(result["radar_metrics"]["infrastructure"])
        self.assertIn("tls", result["evidence"]["coverage"]["unscored_signals"])
        self.assertTrue(any(flag["category"] == "transport_security" for flag in result["red_flags"]))
        required = result["evidence"]["coverage"]["required_signals"]
        emitted = list(result["evidence"]["signals"])
        self.assertEqual(required, list(scorer.REQUIRED_SIGNALS))
        self.assertEqual(set(required), set(emitted))
        self.assertIn("tls", required)

    def test_infrastructure_alias_maps_to_tls_and_risk_is_never_safe(self):
        evidence = self._evidence()
        evidence["signals"].pop("tls")
        evidence["signals"]["infrastructure"] = {
            "status": "OBSERVED_RISK", "source": "tls_fixture",
            "reason": "Certificate/transport risk was observed.", "confidence": "high",
        }
        metrics = self._metrics(100)
        metrics.pop("infrastructure")
        metrics["tls"] = 25
        result = scorer.score_result("test", metrics, [], evidence)
        self.assertEqual(result["evidence"]["signals"]["tls"]["status"], "OBSERVED_RISK")
        self.assertEqual(result["radar_metrics"]["infrastructure"], 25)
        self.assertNotEqual(result["verdict"], "SAFE")
        self.assertTrue(any(flag["category"] == "transport_security" for flag in result["red_flags"]))

    def test_high_score_plus_high_red_flag_is_never_safe(self):
        flag = scorer.make_flag("high", "High-risk test", "A high-severity indicator.", "mock_high")
        result = scorer.score_result("test", self._metrics(100), [flag], self._evidence())
        self.assertEqual(result["trust_score"], 82)
        self.assertEqual(result["verdict"], "SUSPICIOUS")
        self.assertEqual(result["red_flags"], [flag])

    def test_flag_is_preserved_when_another_required_signal_errors(self):
        flag = scorer.make_flag("critical", "Risk present", "Retain this evidence.", "mock_risk")
        evidence = self._evidence()
        evidence["coverage"]["errors"] = {"tls": "tls_timeout"}
        result = scorer.score_result("test", self._metrics(100), [flag], evidence)
        self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
        self.assertIn(flag, result["red_flags"])
        self.assertTrue(any("rủi ro" in part for part in result["summary"].lower().split(";")))

    def test_risk_status_without_caller_flag_is_materialized_and_blocks_safe(self):
        result = scorer.score_result("test", self._metrics(100), [],
                                     self._evidence({"social_engineering": "OBSERVED_RISK"}))
        self.assertNotEqual(result["verdict"], "SAFE")
        self.assertTrue(result["red_flags"])

    def test_all_clear_high_confidence_and_threshold_are_required_for_safe(self):
        for points, expected in ((75, "SAFE"), (74, "SUSPICIOUS"), (40, "SUSPICIOUS"), (39, "DANGER")):
            with self.subTest(points=points):
                result = scorer.score_result("test", self._metrics(points), [], self._evidence())
                self.assertEqual(result["trust_score"], points)
                self.assertEqual(result["verdict"], expected)

    def test_low_confidence_or_n_a_abuse_never_produces_safe(self):
        low_confidence = scorer.score_result("test", self._metrics(100), [],
                                             self._evidence(confidence="medium"))
        self.assertEqual(low_confidence["verdict"], "INSUFFICIENT_DATA")

        abused = self._evidence({signal: "NOT_APPLICABLE" for signal in scorer.REQUIRED_SIGNALS})
        result = scorer.score_result("test", self._metrics(100), [], abused)
        self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
        self.assertTrue(result["evidence"]["coverage"]["invalid_signals"])

        text_abuse = self._evidence({"content": "NOT_APPLICABLE", "social_engineering": "NOT_APPLICABLE"})
        result = scorer.score_result("text", self._metrics(100), [], text_abuse)
        self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
        self.assertIn("content", result["evidence"]["coverage"]["invalid_signals"])

    def test_no_measured_evidence_cannot_be_safe_even_with_full_n_a_policy_slots(self):
        evidence = self._evidence({"domain_age": "NOT_APPLICABLE", "tls": "NOT_APPLICABLE",
                                   "community_trust": "NOT_APPLICABLE", "content": "UNKNOWN",
                                   "social_engineering": "UNKNOWN"})
        result = scorer.score_result("text", self._metrics(100), [], evidence)
        self.assertEqual(result["verdict"], "INSUFFICIENT_DATA")
        self.assertIsNone(result["trust_score"])
        self.assertEqual(result["evidence"]["coverage"]["measured_signals"], [])

    def test_modality_permitted_n_a_with_remaining_clear_signals_is_valid(self):
        evidence = self._evidence({"domain_age": "NOT_APPLICABLE", "tls": "NOT_APPLICABLE",
                                   "community_trust": "NOT_APPLICABLE"})
        metrics = {"domain_age": None, "infrastructure": None, "code_behavior": 90,
                   "social_engineering": 90, "community_trust": None}
        result = scorer.score_result("text", metrics, [], evidence)
        self.assertEqual(result["verdict"], "SAFE")
        self.assertTrue(result["evidence"]["confidence"]["sufficient_for_safe"])
        self.assertEqual(set(result["evidence"]["coverage"]["not_applicable_signals"]),
                         {"domain_age", "tls", "community_trust"})

    def test_only_server_generated_evidence_can_reach_scorer_from_endpoint(self):
        from fastapi.testclient import TestClient
        from main import app
        with tempfile.TemporaryDirectory() as directory, patch.object(db, "DB_PATH", Path(directory) / "api.db"):
            with TestClient(app) as client:
                response = client.post("/api/v1/inspect/text", json={
                    "text": "Thông báo bình thường để kiểm tra.",
                    "evidence": {"signals": {signal: {"status": "CHECKED_CLEAR", "confidence": "high"}
                                               for signal in scorer.REQUIRED_SIGNALS}},
                    "metrics": self._metrics(100),
                })
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["verdict"], "INSUFFICIENT_DATA")
        self.assertIsNone(body["trust_score"])
        self.assertEqual(body["evidence"]["signals"]["social_engineering"]["confidence"], "medium")
        self.assertIsNone(body["radar_metrics"]["domain_age"])

    def test_server_api_safe_response_always_has_numeric_trust_score(self):
        from fastapi.testclient import TestClient
        from main import app
        from routers import inspect_text

        analysis = {"metrics": self._metrics(100), "flags": [], "evidence": self._evidence(),
                    "summary": "Complete high-confidence fixture."}
        with tempfile.TemporaryDirectory() as directory, patch.object(db, "DB_PATH", Path(directory) / "api-safe.db"), \
             patch.object(inspect_text, "analyze_text", return_value=analysis):
            with TestClient(app) as client:
                response = client.post("/api/v1/inspect/text", json={"text": "fixture"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["verdict"], "SAFE")
        self.assertIsInstance(body["trust_score"], int)
        self.assertGreaterEqual(body["trust_score"], scorer.SAFE_MIN_SCORE)

    def test_server_api_required_signals_are_fixed_and_match_signals(self):
        from fastapi.testclient import TestClient
        from main import app
        from routers import inspect_text

        values = ["omitted", None, [], ["tls"], ["caller-controlled", "content"]]
        with tempfile.TemporaryDirectory() as directory, patch.object(db, "DB_PATH", Path(directory) / "api-fields.db"), \
             patch.object(inspect_text, "analyze_text") as analyze_mock:
            with TestClient(app) as client:
                for value in values:
                    evidence = self._evidence()
                    if value == "omitted":
                        evidence["coverage"].pop("required_signals", None)
                    else:
                        evidence["coverage"]["required_signals"] = value
                    analyze_mock.return_value = {"metrics": self._metrics(100), "flags": [],
                                                 "evidence": evidence,
                                                 "summary": "Complete high-confidence fixture."}
                    body = {"text": "fixture"}
                    if value != "omitted":
                        body["evidence"] = {"coverage": {"required_signals": value}}
                    response = client.post("/api/v1/inspect/text", json=body)
                    self.assertEqual(response.status_code, 200)
                    result = response.json()
                    required = result["evidence"]["coverage"]["required_signals"]
                    emitted = list(result["evidence"]["signals"])
                    self.assertEqual(required, list(scorer.REQUIRED_SIGNALS))
                    self.assertEqual(set(required), set(emitted))
                    self.assertEqual(result["verdict"], "SAFE")
                    self.assertIsNotNone(result["trust_score"])

    def test_server_side_all_not_applicable_evidence_never_returns_safe(self):
        from fastapi.testclient import TestClient
        from main import app
        from routers import inspect_text

        all_na = {
            "signals": {signal: {"status": "NOT_APPLICABLE", "source": "server_fixture",
                                 "reason": "Fixture N/A for endpoint regression."}
                        for signal in scorer.REQUIRED_SIGNALS},
            "coverage": {"errors": {}},
        }
        analysis = {"metrics": self._metrics(100), "flags": [], "evidence": all_na,
                    "summary": "Fixture all-N/A"}
        with tempfile.TemporaryDirectory() as directory, patch.object(db, "DB_PATH", Path(directory) / "api-na.db"), \
             patch.object(inspect_text, "analyze_text", return_value=analysis):
            with TestClient(app) as client:
                response = client.post("/api/v1/inspect/text", json={"text": "fixture"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["verdict"], "INSUFFICIENT_DATA")
        self.assertIsNone(body["trust_score"])
        self.assertFalse(body["evidence"]["coverage"]["complete"])
        self.assertEqual(body["evidence"]["coverage"]["measured_signals"], [])
        self.assertIn("content", body["evidence"]["coverage"]["invalid_signals"])


class QRValidationTests(unittest.TestCase):
    @staticmethod
    def _png_header(width: int, height: int) -> bytes:
        ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
        chunk = struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF)
        return b"\x89PNG\r\n\x1a\n" + chunk + struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)

    def test_valid_static_image_is_converted_after_header_checks(self):
        stream = io.BytesIO()
        Image.new("RGB", (8, 8), "white").save(stream, format="PNG")
        image = cv_service._validated_rgb(stream.getvalue())
        self.assertEqual(image.mode, "RGB")
        self.assertEqual(image.size, (8, 8))

    def test_oversized_header_is_rejected_before_pixel_conversion(self):
        oversized = self._png_header(cv_service.MAX_IMAGE_SIDE + 1, 2)
        with patch.object(Image.Image, "convert", side_effect=AssertionError("conversion before dimensions check")):
            with self.assertRaises(ValueError):
                cv_service._validated_rgb(oversized)

    def test_decompression_bomb_dimensions_and_byte_limit_are_rejected(self):
        bomb = self._png_header(cv_service.MAX_IMAGE_PIXELS + 1, 1)
        with patch.object(Image.Image, "convert", side_effect=AssertionError("conversion before pixel check")):
            with self.assertRaises(ValueError):
                cv_service._validated_rgb(bomb)
        with self.assertRaises(ValueError):
            cv_service._validated_rgb(b"x" * (cv_service.MAX_IMAGE_BYTES + 1))

    def test_animated_png_is_rejected(self):
        stream = io.BytesIO()
        frames = [Image.new("RGBA", (2, 2), color) for color in ("red", "blue")]
        frames[0].save(stream, format="PNG", save_all=True, append_images=frames[1:], duration=100, loop=0)
        with self.assertRaisesRegex(ValueError, "nhiều frame"):
            cv_service._validated_rgb(stream.getvalue())


class QRWorkerGuardTests(unittest.TestCase):
    def test_single_job_semaphore_has_no_queue(self):
        from routers.inspect_qr import QR_SLOTS
        self.assertTrue(QR_SLOTS.acquire(blocking=False))
        try:
            self.assertFalse(QR_SLOTS.acquire(blocking=False))
        finally:
            QR_SLOTS.release()

    def test_worker_hard_timeout_kills_child(self):
        from routers import inspect_qr

        class SlowProcess:
            returncode = None
            killed = False

            async def communicate(self):
                await asyncio.sleep(2)
                return b"", b""

            def kill(self):
                self.killed = True
                self.returncode = -9

            async def wait(self):
                return self.returncode

        process = SlowProcess()
        async def run():
            ownership = {"reaper_owns_slot": False}
            with patch.object(inspect_qr, "QR_TIMEOUT_SECONDS", 0.01), \
                 patch.object(inspect_qr.asyncio, "create_subprocess_exec", new=AsyncMock(return_value=process)):
                with self.assertRaises(HTTPException) as context:
                    await inspect_qr._decode_in_worker(b"mock-image", ownership)
            self.assertEqual(context.exception.status_code, 504)
            self.assertTrue(process.killed)
            self.assertFalse(ownership["reaper_owns_slot"])
        asyncio.run(run())


class RequestBodyCapTests(unittest.TestCase):
    def test_chunked_request_without_content_length_is_capped(self):
        from middleware import RequestBodyLimitMiddleware

        async def app(scope, receive, send):
            await receive()
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        middleware = RequestBodyLimitMiddleware(app, {"/upload": 4})
        messages = iter([
            {"type": "http.request", "body": b"abc", "more_body": True},
            {"type": "http.request", "body": b"def", "more_body": False},
        ])
        sent = []
        async def receive():
            return next(messages)
        async def send(message):
            sent.append(message)
        scope = {"type": "http", "path": "/upload", "method": "POST", "headers": []}
        asyncio.run(middleware(scope, receive, send))
        self.assertEqual(sent[0]["status"], 413)


class AudioValidationTests(unittest.TestCase):
    @staticmethod
    def _make_wav(seconds: float, rate: int = 8000, channels: int = 1) -> bytes:
        frames = int(rate * seconds)
        stream = io.BytesIO()
        with wave.open(stream, "wb") as output:
            output.setnchannels(channels)
            output.setsampwidth(2)
            output.setframerate(rate)
            output.writeframes(b"\0\0" * frames * channels)
        return stream.getvalue()

    def _write_wav(self, directory: str, name: str, duration: float) -> Path:
        path = Path(directory) / name
        path.write_bytes(self._make_wav(duration))
        return path

    def test_pcm_wav_at_limit_is_accepted_but_over_limit_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"MAX_AUDIO_DURATION_SECONDS": "120"}):
            accepted = audio_service.inspect_audio_file(self._write_wav(directory, "ok.wav", 120))
            self.assertEqual(accepted["codec"], "pcm_s16le")
            self.assertEqual(accepted["duration_seconds"], 120)
            over = self._write_wav(directory, "too-long.wav", 120.1)
            with self.assertRaisesRegex(audio_service.AudioValidationError, "120 giây") as context:
                audio_service.inspect_audio_file(over)
            self.assertEqual(context.exception.code, "audio_too_long")
            self.assertEqual(context.exception.status_code, 413)

    def test_wav_channel_and_sample_rate_caps(self):
        with tempfile.TemporaryDirectory() as directory:
            too_many_channels = self._write_wav(directory, "surround.wav", 0.1)
            too_many_channels.write_bytes(self._make_wav(0.1, rate=8000, channels=3))
            with self.assertRaisesRegex(audio_service.AudioValidationError, "mono hoặc stereo"):
                audio_service.inspect_audio_file(too_many_channels)

            low_rate = Path(directory) / "low-rate.wav"
            low_rate.write_bytes(self._make_wav(0.1, rate=7999))
            with self.assertRaisesRegex(audio_service.AudioValidationError, "8–48 kHz"):
                audio_service.inspect_audio_file(low_rate)

            valid = Path(directory) / "stereo.wav"
            valid.write_bytes(self._make_wav(1, rate=48000, channels=2))
            info = audio_service.inspect_audio_file(valid)
            self.assertEqual(info["sample_rate"], 48000)
            self.assertEqual(info["channels"], 2)
            self.assertEqual(info["sample_count"], 96000)

    def test_audio_sample_count_cap_is_enforced_before_transcription(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(audio_service, "AUDIO_MAX_SAMPLES", 1000):
            path = Path(directory) / "over-samples.wav"
            path.write_bytes(self._make_wav(0.2, rate=8000, channels=1))
            with self.assertRaisesRegex(audio_service.AudioValidationError, "5.76 triệu mẫu"):
                audio_service.inspect_audio_file(path)

    def test_model_allowlist_is_tiny_or_base_only(self):
        for model in ("tiny", "base"):
            with patch.dict(os.environ, {"AUDIO_MODEL": model}):
                self.assertEqual(audio_service._model_name(), model)
        with patch.dict(os.environ, {"AUDIO_MODEL": "small"}):
            with self.assertRaises(RuntimeError):
                audio_service._model_name()

    def test_audio_concurrency_is_one_and_queue_is_zero(self):
        from routers.inspect_audio import AUDIO_SLOTS, _max_upload_bytes
        self.assertTrue(AUDIO_SLOTS.acquire(blocking=False))
        try:
            self.assertFalse(AUDIO_SLOTS.acquire(blocking=False))
        finally:
            AUDIO_SLOTS.release()
        with patch.dict(os.environ, {"MAX_AUDIO_UPLOAD_MB": "40"}):
            self.assertEqual(_max_upload_bytes(), 12 * 1024 * 1024)

    def test_worker_os_quota_status_reflects_actual_limit_application(self):
        code = (
            "import json; from services.worker_limits import apply_worker_limits; "
            "print(json.dumps(apply_worker_limits(15, 512 * 1024 * 1024)))"
        )
        completed = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).resolve().parents[1],
                                   capture_output=True, text=True, timeout=10, check=True)
        status = json.loads(completed.stdout)["status"]
        self.assertIn(status, {"applied", "partial", "unavailable"})
        if os.name == "posix":
            self.assertEqual(status, "applied")
        else:
            self.assertEqual(status, "unavailable")

    def test_worker_can_be_killed_without_whisper_or_network(self):
        from routers.inspect_audio import AUDIO_SLOTS, _cleanup_audio_job
        async def run():
            self.assertTrue(AUDIO_SLOTS.acquire(blocking=False))
            proc = await asyncio.create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(30)",
                                                         stdout=asyncio.subprocess.DEVNULL,
                                                         stderr=asyncio.subprocess.DEVNULL)
            job = {"process": proc, "path": None, "state": {"reaping": False, "done": False}}
            await _cleanup_audio_job(job)
            await _cleanup_audio_job(job)  # cleanup is idempotent
            self.assertTrue(job["state"]["done"])
            return proc.returncode
        self.assertIsNotNone(asyncio.run(run()))


class GeminiConsentTests(unittest.TestCase):
    def test_api_key_alone_never_calls_gemini(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-key", "GEMINI_OPT_IN": "false"}), \
             patch.object(nlp_service, "_gemini_commentary", side_effect=AssertionError("unexpected network call")):
            result = nlp_service.analyze_text("nội dung mock", allow_gemini=True)
        self.assertFalse(result["evidence"]["gemini_used"])
        self.assertIn("chưa cho phép Gemini", result["evidence"]["gemini_notice"])

    def test_per_request_consent_is_required_even_when_server_enabled(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-key", "GEMINI_OPT_IN": "true"}), \
             patch.object(nlp_service, "_gemini_commentary", side_effect=AssertionError("unexpected network call")):
            result = nlp_service.analyze_text("nội dung mock", allow_gemini=False)
        self.assertFalse(result["evidence"]["gemini_used"])
        self.assertFalse(result["evidence"]["gemini_requested"])

    def test_opted_in_payload_is_capped_to_5000_characters_without_network(self):
        captured = {}
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, size): return json.dumps({"steps": []}).encode()
        class Opener:
            def open(self, request, timeout):
                captured["url"] = request.full_url
                captured["body"] = json.loads(request.data)
                captured["timeout"] = timeout
                return Response()
        with patch.dict(os.environ, {"GEMINI_API_KEY": "mock-key", "GEMINI_OPT_IN": "true"}), \
             patch.object(nlp_service.urllib.request, "build_opener", return_value=Opener()):
            nlp_service._gemini_commentary("z" * 6000)
        self.assertEqual(captured["url"], nlp_service.GEMINI_URL)
        self.assertEqual(captured["body"]["input"].split("\n")[-1], "z" * 5000)
        self.assertEqual(captured["timeout"], 8)
        self.assertFalse(captured["body"]["store"])


class RetentionDeletionTests(unittest.TestCase):
    def test_retention_and_delete_operations(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(db, "DB_PATH", Path(directory) / "history.db"):
            db.init_db()
            now = "2026-10-13T10:00:00+00:00"
            current = {"kind": "mock", "verdict": "INSUFFICIENT_DATA", "trust_score": 25,
                       "created_at": now, "evidence": {"transcription": {"transcript": "mock"}}}
            first = db.save_inspection(current)
            self.assertTrue(db.delete_inspection(first))
            self.assertFalse(db.delete_inspection(first))
            second = db.save_inspection(current)
            old = {**current, "created_at": "2000-01-01T00:00:00+00:00"}
            db.save_inspection(old)
            rows = db.recent_inspections()
            self.assertEqual([row["id"] for row in rows], [second])
            self.assertIsNone(rows[0]["trust_score"])
            another = db.save_inspection(current)
            self.assertEqual(db.delete_all_inspections(), 2)
            self.assertEqual(db.recent_inspections(), [])

    def test_legacy_not_null_score_schema_migrates_and_hides_incomplete_scores(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.db"
            now = "2026-10-13T10:00:00+00:00"
            payload = {"kind": "mock", "verdict": "INSUFFICIENT_DATA", "trust_score": 100,
                       "created_at": now}
            with sqlite3.connect(path) as conn:
                conn.execute("""CREATE TABLE inspections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    trust_score INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )""")
                conn.execute("INSERT INTO inspections(kind,verdict,trust_score,payload_json,created_at) VALUES(?,?,?,?,?)",
                             ("mock", "INSUFFICIENT_DATA", 100, json.dumps(payload), now))
            with patch.object(db, "DB_PATH", path):
                db.init_db()
                rows = db.recent_inspections()
                self.assertEqual(len(rows), 1)
                self.assertIsNone(rows[0]["trust_score"])
                with sqlite3.connect(path) as conn:
                    trust_column = next(row for row in conn.execute("PRAGMA table_info(inspections)")
                                        if row[1] == "trust_score")
                    saved_json = conn.execute("SELECT payload_json FROM inspections WHERE id=?", (rows[0]["id"],)).fetchone()[0]
                self.assertEqual(trust_column[3], 0)
                self.assertIsNone(json.loads(saved_json)["trust_score"])

                new = {"kind": "mock", "verdict": "INSUFFICIENT_DATA", "trust_score": 88,
                       "created_at": now, "evidence": {}}
                db.save_inspection(new)
                self.assertIsNone(db.recent_inspections()[0]["trust_score"])


if __name__ == "__main__":
    unittest.main()
