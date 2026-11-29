# file-text-encryption-tool

## Section 1: Review

What are we solving?
    We are developing a secure file and text encryption tool accessible through a command-line interface (CLI). It protects sensitive file contents by encrypting them with a password-derived key, ensuring that unauthorized users cannot read the original data. The tool also provides integrity and authenticity verification to detect unauthorized modifications to encrypted files.

What are we using?
        Component	Responsibility
        AES-256	    Encrypts and decrypts file contents
        SHA-256	    Cryptographic hashing
        HMAC-SHA256	Verifies integrity and authenticity
        PBKDF2	    Derives cryptographic keys from passwords
        AES-CBC	    Block cipher mode of operation
        PKCS#7	    Handles block padding

Why are we implementing AES, SHA256 & HMAC by ourselves?
    We are implementing the core cryptographic algorithms from scratch to gain practical understanding of their internal working, mathematical foundations and security properties. This project allows us to translate theoretical concepts learned during cryptography studies into functional implementations and understand how individual cryptographic primitives work together to build a secure system.

## Section 2: Threat Model

Security property	            Protection
Confidentiality	                AES-256-CBC
Integrity	                    HMAC-SHA256
Authentication	                HMAC-SHA256
Password-based key derivation   PBKDF2-HMAC-SHA256
Availability	                Not guaranteed by this application

One clarification: HMAC provides integrity and authentication relative to possession of the secret key. It does not establish the real-world identity of a person.

## Section 3: Implementation decisions

Component	        Decision
AES-256	                        Implement ourselves
SHA-256	                        Implement ourselves
HMAC-SHA256	                    Implement ourselves
PBKDF2	                        Implement ourselves
CBC mode	                    Implement ourselves
PKCS#7	                        Implement ourselves
Random generation	            Python secrets
File operations	                Python standard library
CLI	                            Python argparse
Constant-time tag comparison	Python hmac.compare_digest

## Section 4: The Encryption/Decryption Architecture

    1. Encryption workflow
    Imagine you want to encrypt secret.txt using a password.

        The process:
        1. Read the original file as bytes.
        2. Generate a random 16-byte salt.
        3. Generate a random 16-byte IV.
        4. Pass the password and salt to PBKDF2-HMAC-SHA256.
        5. Derive 64 bytes of key material.
        6. Split the material into two keys:
        - First 32 bytes → AES encryption key.
        - Remaining 32 bytes → HMAC authentication key.
        7. Apply PKCS#7 padding to plaintext.
        8. Encrypt padded plaintext using AES-256-CBC.
        9. Construct the file header.
        10. Calculate HMAC-SHA256 over the header and ciphertext.
        11. Combine header, ciphertext and authentication tag.
        12. Save the encrypted file.

    2. Decryption workflow
    The order is particularly important here.
        1. Read the encrypted file.
        2. Validate magic bytes, version, parameters and lengths.
        3. Extract salt, IV, ciphertext and authentication tag.
        4. Derive both keys using the supplied password and stored salt.
        5. Recalculate HMAC over the authenticated data.
        6. Compare calculated and stored tags using hmac.compare_digest.
        7. If authentication fails, stop immediately.
        8. If authentication succeeds, decrypt using AES-CBC.
        9. Remove PKCS#7 padding.
        10. Write the original plaintext file.

    1. Why derive 64 bytes instead of using the password directly?
        Suppose your password is:

        myPassword123

        Can we directly use this as an AES-256 key?

        No. AES-256 requires a key of exactly 256 bits (32 bytes).

        But passwords:
        - Can have different lengths.
        - Can contain predictable patterns.
        - Are generally not uniformly random.
        - May be vulnerable to dictionary attacks.
        So we use PBKDF2.

        PBKDF2 takes:
        - Password
        - Random salt
        - Iteration count
        - HMAC-SHA256
        And produces cryptographic key material.

        We request 64 bytes because we need two separate keys.

    2. Why split the 64 bytes into two keys?
        Our application performs two different operations:
            PBKDF2 output: 64 bytes (512 bits)
        
            32 bytes : AES key
            Used for encryption and decryption.
            32 bytes : HMAC key
            Used for authentication and integrity verification.
            
        Why not use the same key for both?
            Because encryption and authentication are separate cryptographic purposes. Using independent keys provides better security separation and avoids unintended interactions between the two operations.

        This is called key separation.

    3. Why verify HMAC before AES decryption?
        Imagine an attacker modifies your encrypted file.

        Without HMAC verification, your application might decrypt manipulated ciphertext.

        With CBC mode, manipulated ciphertext can also affect padding. If your application exposes different errors for invalid padding and other failures, an attacker may exploit that information through a padding-oracle attack.

        Our solution:
            1. Verify HMAC first.
            2. If verification fails, reject the file.
            3. Only decrypt authenticated ciphertext.
        This is the core idea behind Encrypt-then-MAC.

## Section 5 — Binary File Format
    Now we're designing how the encrypted data will actually be stored on disk.

    Our encrypted file must contain enough information for the program to decrypt it later, without storing the password or secret keys.
    1. Proposed binary structure
        We'll use this format:
        file-text-encryption-tool format
        Magic bytes
        (File identification)
        8 bytes

        Version
        (Format version)
        1 byte

        KDF ID
        (Identifies PBKDF2-HMAC-SHA256)
        1 byte

        Iterations
        (PBKDF2 iteration count)
        4 bytes

        Salt
        (Password-based derivation)
        16 bytes

        IV
        (AES-CBC initialization vector)
        16 bytes
        
        Ciphertext length
        (Length of ciphertext)
        8 bytes

        Ciphertext
        (Encrypted file contents)
        Variable

        HMAC tag
        (Authentication and integrity)
        32 bytes

        All multibyte integer fields will use big-endian byte order.
    
    2. Understand each field
        
        Magic bytes:    A fixed identifier, for example FTEXTENC, that identifies files created by our application.
        
        Version:    Initially 1. This allows us to change the file format in future without breaking older encrypted files.
        
        KDF ID:    Identifies the key derivation algorithm. We'll assign a fixed identifier to PBKDF2-HMAC-SHA256.

        Iterations:    Stores the PBKDF2 iteration count so the decryption process uses the same parameters as encryption.

        Salt:    Random 16-byte value generated using secrets.

        IV:    Random 16-byte value generated for AES-CBC.

        Ciphertext length:    Stores the number of ciphertext bytes. This helps us locate the authentication tag reliably.

        HMAC tag:    A 32-byte authentication tag generated using HMAC-SHA256.
    
    3. Which fields should HMAC authenticate?
        We will authenticate:
        - Magic bytes
        - Version
        - KDF ID
        - Iteration count
        - Salt
        - IV
        - Ciphertext length
        - Ciphertext
        In other words, everything except the HMAC tag itself.
        This prevents an attacker from changing not just the encrypted content but also the metadata that controls how decryption works.

    4. Why store the salt if it isn't secret?
        Suppose two users encrypt files using the same password.

        Without salt:
        - Both users derive identical keys.
        - Identical plaintexts encrypted with the same key and IV can produce identical ciphertexts.
        With random salt:
        - Both users derive different keys, even with identical passwords.
        - This makes precomputed password attacks harder to reuse across files.
        
        The salt is stored in the encrypted file because we need it again during decryption.

    5. Why store the PBKDF2 iteration count?
        
        The iteration count is actually a security and performance parameter.

        Imagine encryption uses 600,000 iterations.

        During decryption, we must use exactly the same iteration count to derive the same keys.

        Storing it also allows us to increase the iteration count in future versions without making older files undecryptable.

        Remember:
        - More iterations = more computational work for password guessing.
        - More iterations = slower legitimate encryption and decryption.
        It is not based on the password length.
    
    6. Why authenticate the header and IV?
        They participate in the cryptographic process.

        More specifically:
        - Changing the IV changes the first decrypted CBC block.
        - Changing the iteration count or KDF identifier can alter key derivation.
        - Changing the salt changes the derived keys.
        - Changing the ciphertext changes the decrypted output.
        Therefore, we authenticate all these fields to prevent undetected manipulation.

    One additional implementation decision: when parsing the file, reject unsupported versions, unknown KDF identifiers, invalid iteration counts, inconsistent ciphertext lengths and truncated files before proceeding.

