"""Gradio web application for the local secure file and message agent."""

from __future__ import annotations

import atexit
import tempfile
from pathlib import Path

import gradio as gr

from secure_agent import EncryptionError, SecureVaultAgent

agent = SecureVaultAgent()
_output_files: set[str] = set()


def _output_path(data: bytes, filename: str) -> str:
    suffix = Path(filename).suffix[:16] or ".bin"
    with tempfile.NamedTemporaryFile(
        mode="wb", prefix="secure-vault-", suffix=suffix, delete=False
    ) as output:
        output.write(data)
        _output_files.add(output.name)
        return output.name


def _cleanup_output_files() -> None:
    for file_path in _output_files:
        try:
            Path(file_path).unlink()
        except FileNotFoundError:
            pass


atexit.register(_cleanup_output_files)


def process_file(
    file_path: str | None,
    passphrase: str,
    operation: str,
) -> tuple[str, str | None]:
    if file_path is None:
        return "Choose a file first.", None
    filename = Path(file_path).name
    try:
        file_bytes = Path(file_path).read_bytes()
        if operation == "Encrypt":
            result = agent.encrypt_file(file_bytes, passphrase)
            output_name = f"{Path(filename).name}.taenc"
        elif operation == "Decrypt":
            result = agent.decrypt_file(file_bytes, passphrase)
            output_name = Path(filename).name.removesuffix(".taenc")
            if output_name == Path(filename).name:
                output_name = f"decrypted-{Path(filename).name}"
        else:
            return "Choose Encrypt or Decrypt.", None
        path = _output_path(result.data, output_name)
        return result.summary, path
    except EncryptionError as error:
        return str(error), None


def process_message(
    message: str, passphrase: str, operation: str
) -> tuple[str, str]:
    try:
        if operation == "Encrypt":
            result = agent.encrypt_message(message, passphrase)
            return result.summary, result.data.decode("ascii")
        if operation == "Decrypt":
            result = agent.decrypt_message(message.strip(), passphrase)
            return result.summary, result.data.decode("utf-8")
        return "Choose Encrypt or Decrypt.", ""
    except EncryptionError as error:
        return str(error), ""


def build_app() -> gr.Blocks:
    with gr.Blocks(title="Text Analyzer | Secure Vault Agent") as demo:
        gr.Markdown(
            """
            # Secure Vault Agent
            Encrypt and decrypt files or messages with authenticated encryption.
            Workflows run in this app; uploaded content is not sent to an AI model.

            **Important:** Colab's shared Gradio URL is public and temporary.
            Use synthetic/test data there. For confidential data, run this app
            locally or in an authenticated, trusted environment.
            """
        )
        with gr.Tab("Files"):
            gr.Markdown(
                "Choose a file and an operation. Decryption verifies integrity before "
                "the recovered file is made available."
            )
            file_input = gr.File(
                label="File to encrypt or decrypt",
                type="filepath",
                file_count="single",
            )
            file_operation = gr.Radio(
                ["Encrypt", "Decrypt"], value="Encrypt", label="Operation"
            )
            file_passphrase = gr.Textbox(
                label="Passphrase (12+ characters)",
                type="password",
            )
            file_button = gr.Button("Run secure file workflow", variant="primary")
            file_status = gr.Markdown()
            file_output = gr.File(label="Result file", interactive=False)
            file_button.click(
                process_file,
                inputs=[file_input, file_passphrase, file_operation],
                outputs=[file_status, file_output],
                show_api=False,
            )
        with gr.Tab("Messages"):
            gr.Markdown(
                "Encrypt a message into a shareable token, or paste a token to decrypt. "
                "Send the passphrase to the recipient through a different channel."
            )
            message_operation = gr.Radio(
                ["Encrypt", "Decrypt"], value="Encrypt", label="Operation"
            )
            message_input = gr.Textbox(
                label="Message or encrypted token", lines=8, max_lines=16
            )
            message_passphrase = gr.Textbox(
                label="Passphrase (12+ characters)",
                type="password",
            )
            message_button = gr.Button(
                "Run secure message workflow", variant="primary"
            )
            message_status = gr.Markdown()
            message_output = gr.Textbox(label="Result", lines=8, max_lines=16)
            message_button.click(
                process_message,
                inputs=[message_input, message_passphrase, message_operation],
                outputs=[message_status, message_output],
                show_api=False,
            )
        gr.Markdown(
            "AES-256-GCM provides confidentiality and tamper detection. Keep your "
            "passphrase private: losing it means the data cannot be recovered."
        )
    return demo


if __name__ == "__main__":
    build_app().launch(show_error=True, max_file_size=26 * 1024 * 1024)
