import argparse
import getpass
from files_crypto import encrypt_file, decrypt_file
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(
        description="Password-based file encryption tool"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    encrypt_parser = subparsers.add_parser("encrypt")
    encrypt_parser.add_argument("input")
    encrypt_parser.add_argument("output")

    decrypt_parser = subparsers.add_parser("decrypt")
    decrypt_parser.add_argument("input")
    decrypt_parser.add_argument("output")

    args = parser.parse_args()
    password = getpass.getpass("Enter password: ").encode()

    try:
        if args.command == "encrypt":
            encrypt_file(args.input, args.output, password)
            print("File encrypted successfully.")

        elif args.command == "decrypt":
            decrypt_file(args.input, args.output, password)
            print("File decrypted successfully.")

    except FileNotFoundError:
        parser.error("Input file not found.")

    except PermissionError:
        parser.error("Permission denied while accessing a file.")

    except ValueError as e:
        parser.error(str(e))

if __name__ == "__main__":
    main()