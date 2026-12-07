"""
File Protection Utility
Encrypts and decrypts files using Fernet authenticated encryption.

Install dependency:
    python -m pip install cryptography

Examples:
    python file_protection_utility.py encrypt notes.txt notes.txt.enc
    python file_protection_utility.py decrypt notes.txt.enc notes_restored.txt
    python file_protection_utility.py hash notes.txt
"""

import argparse
import base64
import getpass
import hashlib
import os
import sys

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


SALT_SIZE = 16
ITERATIONS = 600_000
KEY_LENGTH = 32


def create_key(password, salt):
    """Derive a Fernet-compatible key from a password and random salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def encrypt_file(input_path, output_path, password):
    """Encrypt a file and save salt + encrypted data in the output file."""
    with open(input_path, "rb") as file:
        original_data = file.read()

    salt = os.urandom(SALT_SIZE)
    key = create_key(password, salt)
    encrypted_data = Fernet(key).encrypt(original_data)

    # Store the salt at the beginning so it is available during decryption.
    with open(output_path, "wb") as file:
        file.write(salt + encrypted_data)

    print("File encrypted successfully:", output_path)


def decrypt_file(input_path, output_path, password):
    """Decrypt a file. A wrong password will not create an output file."""
    with open(input_path, "rb") as file:
        stored_data = file.read()

    if len(stored_data) <= SALT_SIZE:
        raise ValueError("The encrypted file is too short or invalid.")

    salt = stored_data[:SALT_SIZE]
    encrypted_data = stored_data[SALT_SIZE:]

    key = create_key(password, salt)

    try:
        # Decrypt fully before opening/creating the output file.
        original_data = Fernet(key).decrypt(encrypted_data)
    except InvalidToken:
        print("Wrong password or damaged encrypted file. No output file was created.")
        return False

    with open(output_path, "wb") as file:
        file.write(original_data)

    print("File decrypted successfully:", output_path)
    return True


def calculate_sha256(file_path):
    """Return the SHA-256 hash of a file."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(
        description="Password-based file encryption and decryption utility."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    encrypt_parser = subparsers.add_parser("encrypt", help="Encrypt a file")
    encrypt_parser.add_argument("input", help="File to encrypt")
    encrypt_parser.add_argument("output", help="Name for encrypted output")

    decrypt_parser = subparsers.add_parser("decrypt", help="Decrypt a file")
    decrypt_parser.add_argument("input", help="Encrypted file")
    decrypt_parser.add_argument("output", help="Name for restored output")

    hash_parser = subparsers.add_parser("hash", help="Calculate a file's SHA-256 hash")
    hash_parser.add_argument("input", help="File to hash")

    args = parser.parse_args()

    try:
        if args.command == "encrypt":
            password = getpass.getpass("Enter password: ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("Passwords do not match.")
                return
            if not password:
                print("Password cannot be empty.")
                return
            encrypt_file(args.input, args.output, password)

        elif args.command == "decrypt":
            password = getpass.getpass("Enter password: ")
            decrypt_file(args.input, args.output, password)

        elif args.command == "hash":
            print("SHA-256:", calculate_sha256(args.input))

    except FileNotFoundError:
        print("Error: The input file was not found.")
    except PermissionError:
        print("Error: Permission denied. Check the file or folder permissions.")
    except OSError as error:
        print("File error:", error)
    except ValueError as error:
        print("Error:", error)


if __name__ == "__main__":
    main()
