import tempfile
import unittest
from pathlib import Path

from app import process_file, process_message
from secure_agent import (
    EncryptionError,
    SecureVaultAgent,
    decrypt_bytes,
    decrypt_message,
    encrypt_bytes,
    encrypt_message,
)

PASSPHRASE = "a-long-test-passphrase"


class SecureAgentTests(unittest.TestCase):
    def test_file_round_trip_and_randomized_envelopes(self):
        content = b"\x00image data\xff"
        first = encrypt_bytes(content, PASSPHRASE)
        second = encrypt_bytes(content, PASSPHRASE)

        self.assertNotEqual(first, second)
        self.assertEqual(decrypt_bytes(first, PASSPHRASE), content)

    def test_wrong_passphrase_and_tampered_content_fail_authentication(self):
        envelope = encrypt_bytes(b"private", PASSPHRASE)
        tampered = envelope[:-1] + bytes([envelope[-1] ^ 1])

        with self.assertRaisesRegex(EncryptionError, "incorrect or the data was changed"):
            decrypt_bytes(envelope, "another-long-test-passphrase")
        with self.assertRaisesRegex(EncryptionError, "incorrect or the data was changed"):
            decrypt_bytes(tampered, PASSPHRASE)

    def test_rejects_bad_envelopes_and_short_passphrases(self):
        with self.assertRaisesRegex(EncryptionError, "supported encrypted file"):
            decrypt_bytes(b"not encrypted", PASSPHRASE)
        with self.assertRaisesRegex(EncryptionError, "at least 12"):
            encrypt_bytes(b"data", "short")

    def test_message_round_trip_and_bad_tokens(self):
        message = "A confidential message: café 🔒"
        token = encrypt_message(message, PASSPHRASE)

        self.assertTrue(token.startswith("TAENC1:"))
        self.assertEqual(decrypt_message(token, PASSPHRASE), message)
        with self.assertRaisesRegex(EncryptionError, "valid Base64"):
            decrypt_message("TAENC1:!", PASSPHRASE)

    def test_agent_returns_actionable_encrypted_file_result(self):
        result = SecureVaultAgent().encrypt_file(b"document", PASSPHRASE)

        self.assertEqual(result.action, "encrypt_file")
        self.assertEqual(decrypt_bytes(result.data, PASSPHRASE), b"document")

    def test_ui_callbacks_round_trip_files_and_messages(self):
        source_data = b"an image or document"
        generated_files = []
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.bin"
            source.write_bytes(source_data)
            status, encrypted_path = process_file(
                str(source), PASSPHRASE, "Encrypt"
            )
            self.assertIn("encrypted", status)
            self.assertIsNotNone(encrypted_path)
            generated_files.append(Path(encrypted_path))

            status, decrypted_path = process_file(
                encrypted_path, PASSPHRASE, "Decrypt"
            )
            self.assertIn("decrypted", status)
            self.assertIsNotNone(decrypted_path)
            generated_files.append(Path(decrypted_path))
            self.assertEqual(Path(decrypted_path).read_bytes(), source_data)

            status, token = process_message("hello secure world", PASSPHRASE, "Encrypt")
            self.assertIn("encrypted", status)
            status, message = process_message(token, PASSPHRASE, "Decrypt")
            self.assertIn("decrypted", status)
            self.assertEqual(message, "hello secure world")

        for generated_file in generated_files:
            generated_file.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
