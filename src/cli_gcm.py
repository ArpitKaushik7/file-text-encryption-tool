import argparse
import getpass
from files_crypto_gcm import encrypt_file, decrypt_file

def main():
    parser = argparse.ArgumentParser(
        description="AES-256-GCM File Encryption Tool"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    encrypt_parser = subparsers.add_parser("encrypt")
    encrypt_parser.add_argument("input")
    encrypt_parser.add_argument("output")

    decrypt_parser = subparsers.add_parser("decrypt")
    decrypt_parser.add_argument("input")
    decrypt_parser.add_argument("output")

    args = parser.parse_args()

    password = getpass.getpass("Enter password: ").encode()

    if args.command == "encrypt":
        encrypt_file(args.input, args.output, password)
        print("File encrypted successfully.")

    elif args.command == "decrypt":
        decrypt_file(args.input, args.output, password)
        print("File decrypted successfully.")

if __name__ == "__main__":
    main()