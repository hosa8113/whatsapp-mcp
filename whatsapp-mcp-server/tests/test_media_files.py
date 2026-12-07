import math
import os
import secrets
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import wave
from pathlib import Path
from unittest import mock

import requests

import audio
import bridge_client
import media_files
import whatsapp
from tests import fakes
from media_files import FORBIDDEN, NOT_ALLOWED, NOT_FOUND, TOO_LARGE, MediaFileError

MARKER = b"SYNTHETIC-SECRET-CONTENT"
HAS_FFMPEG = shutil.which("ffmpeg") is not None


def write_wav(path: Path, frames: int = 4000) -> None:
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(b"".join(struct.pack("<h", int(8000 * math.sin(i / 5))) for i in range(frames)))


class MediaTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.upload = self.base / "uploads"
        self.upload.mkdir(mode=0o700)
        self.outside = self.base / "outside.txt"
        self.outside.write_bytes(MARKER)
        self.token = secrets.token_hex(32)
        self.env = mock.patch.dict(os.environ, {
            "WHATSAPP_MEDIA_UPLOAD_DIR": str(self.upload),
            "WHATSAPP_MEDIA_MAX_UPLOAD_BYTES": "100000",
            "WHATSAPP_BRIDGE_TOKEN": self.token,
        })
        self.env.start()
        os.environ.pop("WHATSAPP_BRIDGE_URL", None)
        bridge_client.reset_settings()

    def tearDown(self):
        self.env.stop()
        bridge_client.reset_settings()
        self.tmp.cleanup()

    def put(self, name, data=b"synthetic media"):
        path = self.upload / name
        path.write_bytes(data)
        return path

    def assert_rejected(self, requested, expected):
        with self.assertRaises(MediaFileError) as ctx:
            media_files.check_upload(requested)
        self.assertEqual(str(ctx.exception), expected)
        self.assertNotIn(MARKER.decode(), str(ctx.exception))
        self.assertNotIn(str(self.base), str(ctx.exception))

    def bridge_mock(self):
        return mock.patch.object(requests.Session, "request", autospec=True, side_effect=fakes.session_router())


class UploadPathTests(MediaTestCase):
    def test_allowed_media_path(self):
        self.put("photo.jpg")
        expected = str(self.upload / "photo.jpg")
        self.assertEqual(media_files.check_upload("photo.jpg"), expected)
        self.assertEqual(media_files.check_upload(expected), expected)
        self.assertEqual(media_files.check_upload(str(self.upload / "." / "photo.jpg")), expected)

    def test_not_allowed_media_paths(self):
        (self.upload / "sub").mkdir()
        (self.upload / "sub" / "x.jpg").write_bytes(b"x")
        for requested in [
            str(self.outside), "/etc/passwd", "../outside.txt", "sub/x.jpg", str(self.upload / "sub" / "x.jpg"),
            str(self.upload / ".." / "outside.txt"), str(self.upload), "", ".", "..", "a\\b", "x\x00y", "x\ny",
            "a" * 256, "\udcff.jpg",
        ]:
            with self.subTest(requested=repr(requested)):
                self.assert_rejected(requested, NOT_ALLOWED)

    def test_missing_file(self):
        self.assert_rejected("missing.jpg", NOT_FOUND)

    def test_symlinks(self):
        self.put("real.jpg")
        os.symlink(self.outside, self.upload / "to-outside.jpg")
        os.symlink("real.jpg", self.upload / "to-inside.jpg")
        os.symlink("..", self.upload / "parent")
        for requested in ["to-outside.jpg", "to-inside.jpg", "parent", str(self.upload / "parent" / "outside.txt")]:
            with self.subTest(requested=requested):
                self.assert_rejected(requested, NOT_ALLOWED)

    def test_symlinked_upload_directory_rejected(self):
        link = self.base / "link-to-uploads"
        os.symlink(self.upload, link)
        self.put("photo.jpg")
        with mock.patch.dict(os.environ, {"WHATSAPP_MEDIA_UPLOAD_DIR": str(link)}):
            with self.assertRaises(MediaFileError):
                media_files.check_upload("photo.jpg")

    def test_directory_and_fifo(self):
        (self.upload / "folder").mkdir()
        os.mkfifo(self.upload / "pipe.ogg")
        done = threading.Event()

        def check():
            for name in ("folder", "pipe.ogg"):
                with self.subTest(name=name):
                    self.assert_rejected(name, NOT_ALLOWED)
            done.set()

        t = threading.Thread(target=check)
        t.start()
        t.join(5)
        self.assertTrue(done.is_set(), "opening a FIFO must not block")

    def test_synthetic_session_and_secret_files(self):
        session = self.base / "store" / "whatsapp.db"
        session.parent.mkdir(mode=0o700)
        session.write_bytes(b"SQLite format 3\x00" + MARKER)
        self.assert_rejected(str(session), NOT_ALLOWED)
        os.link(session, self.upload / "innocent.jpg")  # hard link into the upload dir
        self.assert_rejected("innocent.jpg", NOT_ALLOWED)
        for name, data in {
            "whatsapp.db": b"x", "messages.db-wal": b"x", ".env": b"TOKEN=x", ".env.prod": b"x", "id_ed25519": b"x",
            "server.key": b"x", "tls.pem": b"x", ".bridge-token": b"x",
            "copy.jpg": b"SQLite format 3\x00" + MARKER,
            "notes.txt": b"-----BEGIN RSA PRIVATE KEY-----\n" + MARKER + b"\n-----END RSA PRIVATE KEY-----\n",
        }.items():
            with self.subTest(name=name):
                self.put(name, data)
                self.assert_rejected(name, FORBIDDEN)

    def test_size_limit(self):
        with mock.patch.dict(os.environ, {"WHATSAPP_MEDIA_MAX_UPLOAD_BYTES": "100"}):
            self.put("exact.bin", b"a" * 100)
            self.put("big.bin", b"a" * 101)
            self.assertTrue(media_files.check_upload("exact.bin"))
            self.assert_rejected("big.bin", TOO_LARGE)


class SendToolTests(MediaTestCase):
    def test_no_bridge_call_for_invalid_input(self):
        self.put("big.bin", b"a" * 200)
        with mock.patch.dict(os.environ, {"WHATSAPP_MEDIA_MAX_UPLOAD_BYTES": "100"}), self.bridge_mock() as req:
            results = [
                whatsapp.send_file("10000000009", str(self.outside)),
                whatsapp.send_file("10000000009", "../outside.txt"),
                whatsapp.send_file("10000000009", "big.bin"),
                whatsapp.send_audio_message("10000000009", str(self.outside)),
                whatsapp.send_audio_message("10000000009", "missing.mp3"),
            ]
        self.assertEqual(fakes.send_calls(req), [])
        for success, message in results:
            self.assertFalse(success)
            for secret in (MARKER.decode(), self.token, str(self.outside)):
                self.assertNotIn(secret, message)

    def test_valid_file_sends_normalized_path(self):
        self.put("doc.pdf")
        with self.bridge_mock() as req:
            success, _ = whatsapp.send_file("10000000009", "doc.pdf")
        self.assertTrue(success)
        self.assertEqual(req.call_args.kwargs["json"]["media_path"], str(self.upload / "doc.pdf"))


@unittest.skipUnless(HAS_FFMPEG, "ffmpeg not installed")
class AudioConversionTests(MediaTestCase):
    def temp_files(self):
        return [p for p in self.upload.iterdir() if p.name.startswith(media_files.TEMP_AUDIO_PREFIX)]

    def test_converted_audio_is_private_temporary_and_removed(self):
        write_wav(self.upload / "voice.wav")
        seen = {}

        def inspect(session, method, url, **kwargs):
            path = Path(kwargs["json"]["media_path"])
            st = path.lstat()
            seen.update(parent=path.parent, mode=stat.S_IMODE(st.st_mode), regular=stat.S_ISREG(st.st_mode),
                        magic=path.read_bytes()[:4], name=path.name)
            return fakes.response(200, {"success": True, "message": "ok"})

        with mock.patch.object(requests.Session, "request", autospec=True, side_effect=fakes.session_router(inspect)):
            success, _ = whatsapp.send_audio_message("10000000009", "voice.wav")
        self.assertTrue(success)
        self.assertEqual(seen["parent"], self.upload)
        self.assertEqual(seen["mode"], 0o600)
        self.assertTrue(seen["regular"])
        self.assertEqual(seen["magic"], b"OggS")
        self.assertTrue(seen["name"].startswith(media_files.TEMP_AUDIO_PREFIX))
        self.assertEqual(self.temp_files(), [], "temporary audio must be removed")

    def test_temp_file_removed_when_bridge_call_fails(self):
        write_wav(self.upload / "voice.wav")
        with mock.patch.object(requests.Session, "request", autospec=True,
                               side_effect=fakes.session_router(requests.ConnectionError("down"))) as req:
            success, _ = whatsapp.send_audio_message("10000000009", "voice.wav")
        self.assertEqual(len(fakes.send_calls(req)), 1, "conversion succeeded, the send call failed")
        self.assertFalse(success)
        self.assertEqual(self.temp_files(), [])

    def test_temp_file_removed_when_conversion_fails(self):
        self.put("broken.mp3", b"not audio at all " + MARKER)
        with self.bridge_mock() as req:
            success, message = whatsapp.send_audio_message("10000000009", "broken.mp3")
        self.assertFalse(success)
        self.assertEqual(fakes.send_calls(req), [])
        self.assertEqual(self.temp_files(), [])
        self.assertNotIn(MARKER.decode(), message)

    def test_ogg_is_sent_without_conversion(self):
        self.put("voice.ogg", b"OggS synthetic")
        with self.bridge_mock() as req, mock.patch.object(audio, "convert_fd_to_opus_ogg") as convert:
            success, _ = whatsapp.send_audio_message("10000000009", "voice.ogg")
        self.assertTrue(success)
        convert.assert_not_called()
        self.assertEqual(req.call_args.kwargs["json"]["media_path"], str(self.upload / "voice.ogg"))

    def test_output_size_limit(self):
        write_wav(self.upload / "voice.wav", frames=40000)
        with open(self.upload / "voice.wav", "rb") as src, open(self.base / "out.ogg", "wb") as dst:
            with self.assertRaises(audio.AudioConversionError) as ctx:
                audio.convert_fd_to_opus_ogg(src.fileno(), dst.fileno(), 100, 60)
        self.assertIn("exceeds", str(ctx.exception))

    def test_reference_formats_cannot_read_other_files(self):
        secret = self.base / "secret.wav"
        write_wav(secret)
        for name, content in {
            "playlist.mp3": f"#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXTINF:1,\nfile:{secret}\n#EXT-X-ENDLIST\n",
            "concat.mp3": f"ffconcat version 1.0\nfile 'file:{secret}'\n",
            "relative.mp3": "ffconcat version 1.0\nfile 'secret.wav'\n",
        }.items():
            with self.subTest(name=name), self.bridge_mock() as req:
                self.put(name, content.encode())
                success, _ = whatsapp.send_audio_message("10000000009", name)
                self.assertFalse(success)
                self.assertEqual(fakes.send_calls(req), [])
        self.assertEqual(self.temp_files(), [])


class FfmpegInvocationTests(MediaTestCase):
    def test_secure_ffmpeg_arguments(self):
        cmd = audio.FFMPEG_COMMAND
        self.assertIsInstance(cmd, tuple)
        self.assertEqual(cmd[cmd.index("-protocol_whitelist") + 1], "pipe")
        self.assertEqual(cmd[cmd.index("-i") + 1], "pipe:0")
        self.assertEqual(cmd[-1], "pipe:1")
        self.assertLess(cmd.index("-protocol_whitelist"), cmd.index("-i"))

        self.put("voice.mp3", b"ID3 synthetic")
        with mock.patch.object(subprocess, "Popen", wraps=subprocess.Popen) as popen, self.bridge_mock():
            whatsapp.send_audio_message("10000000009", "voice.mp3")
        self.assertTrue(popen.called)
        args, kwargs = popen.call_args
        self.assertEqual(tuple(args[0]), audio.FFMPEG_COMMAND)
        self.assertNotIn("voice.mp3", " ".join(args[0]))
        self.assertNotIn(str(self.upload), " ".join(args[0]))
        self.assertFalse(kwargs.get("shell", False))
        self.assertIsInstance(kwargs["stdin"], int, "ffmpeg reads the verified descriptor, not a path")

    def test_timeout_kills_converter(self):
        self.put("voice.wav", b"x")
        slow = (os.sys.executable, "-c", "import time; time.sleep(30)")
        with open(self.upload / "voice.wav", "rb") as src, open(self.base / "o.ogg", "wb") as dst, \
                mock.patch.object(audio, "FFMPEG_COMMAND", slow):
            started = time.monotonic()
            with self.assertRaises(audio.AudioConversionError) as ctx:
                audio.convert_fd_to_opus_ogg(src.fileno(), dst.fileno(), 1000, 0.5)
        self.assertIn("timed out", str(ctx.exception))
        self.assertLess(time.monotonic() - started, 10)

    def test_missing_ffmpeg(self):
        self.put("voice.wav", b"x")
        with mock.patch.object(audio, "FFMPEG_COMMAND", ("definitely-not-ffmpeg-binary",)), self.bridge_mock() as req:
            success, message = whatsapp.send_audio_message("10000000009", "voice.wav")
        self.assertFalse(success)
        self.assertIn("ffmpeg is not installed", message)
        self.assertEqual(fakes.send_calls(req), [])
        self.assertEqual([p for p in self.upload.iterdir() if p.name.startswith(".mcp-audio-")], [])


if __name__ == "__main__":
    unittest.main()
