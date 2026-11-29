
import streamlit as st
from pathlib import Path
from tempfile import TemporaryDirectory
from cryptography.exceptions import InvalidTag

from files_crypto import (
    encrypt_file as encrypt_cbc,
    decrypt_file as decrypt_cbc
)

from files_crypto_gcm import (
    encrypt_file as encrypt_gcm,
    decrypt_file as decrypt_gcm
)


st.set_page_config(
    page_title="Secure File Encryption Tool",
    page_icon="🔐",
    layout="centered"
)

st.title("🔐 Secure File Encryption Tool")

st.markdown(
    "Encrypt and decrypt files using AES-256-CBC + HMAC "
    "or AES-256-GCM."
)

st.info(
    "Educational project. Do not upload confidential or sensitive files. "
    "This application is not independently audited."
)

st.divider()

# Select encryption algorithm
algorithm = st.selectbox(
    "Select Encryption Algorithm",
    [
        "AES-256-GCM",
        "AES-256-CBC + HMAC-SHA256"
    ]
)

# Select operation
operation = st.radio(
    "Choose Operation",
    ["Encrypt", "Decrypt"],
    horizontal=True
)

# Upload file
uploaded_file = st.file_uploader(
    "Upload your file",
    type=None
)

# Password
password = st.text_input(
    "Enter Password",
    type="password"
)

st.divider()

# Process file
if st.button(
    f"{operation} File",
    type="primary",
    use_container_width=True,
    disabled=uploaded_file is None or not password
):

    with TemporaryDirectory() as temp_dir:

        temp_dir = Path(temp_dir)

        input_path = temp_dir / Path(uploaded_file.name).name
        output_path = temp_dir / "output.bin"

        input_path.write_bytes(uploaded_file.getvalue())

        password_bytes = password.encode("utf-8")

        try:

            # Select implementation
            if algorithm == "AES-256-GCM":
                encrypt_function = encrypt_gcm
                decrypt_function = decrypt_gcm
            else:
                encrypt_function = encrypt_cbc
                decrypt_function = decrypt_cbc

            # Encrypt
            if operation == "Encrypt":

                encrypt_function(
                    str(input_path),
                    str(output_path),
                    password_bytes
                )

                output_filename = Path(uploaded_file.name).name + ".enc"

            # Decrypt
            else:

                decrypt_function(
                    str(input_path),
                    str(output_path),
                    password_bytes
                )

                original_name = Path(uploaded_file.name).name

                if original_name.endswith(".enc"):
                    output_filename = original_name[:-4]
                else:
                    output_filename = "decrypted_" + original_name

            # Read result before temporary directory is cleaned up
            result = output_path.read_bytes()

            st.success(f"{operation} completed successfully!")

            st.download_button(
                label="Download Result",
                data=result,
                file_name=output_filename,
                mime="application/octet-stream",
                use_container_width=True
            )

        except InvalidTag:
            st.error(
                "Authentication failed. Wrong password "
                "or modified encrypted file."
            )

        except (ValueError, OSError) as error:
            st.error(f"Operation failed: {error}")

        except Exception:
            st.error("An unexpected error occurred.")
