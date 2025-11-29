import timeit
import oqs
import os

# Imports for the new ECC implementation using the 'cryptography' library
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --- 1. Standard ECC Key Agreement (ECDH) ---

def standard_ecc_core_cryptography():
    """
    Simulates a standard 2-party key agreement using Elliptic Curve
    Diffie-Hellman (ECDH) with the 'cryptography' library.
    """
    # 1. Key generation for User A
    private_key_A = ec.generate_private_key(ec.SECP384R1())
    public_key_A = private_key_A.public_key()
    
    # 2. Key generation for User B
    private_key_B = ec.generate_private_key(ec.SECP384R1())
    public_key_B = private_key_B.public_key()

    # 3. Key Agreement: Each user derives the same shared secret.
    shared_secret_A = private_key_A.exchange(ec.ECDH(), public_key_B)
    shared_secret_B = private_key_B.exchange(ec.ECDH(), public_key_A)

    if shared_secret_A != shared_secret_B:
        raise Exception("ECDH key agreement failed!")
        
    # 4. (Best Practice) Derive a final key from the shared secret.
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'ecdhe-key-agreement',
    ).derive(shared_secret_A)
    
    return derived_key

# --- 2. Post-Quantum KEM (using oqs) ---

def lattice_modified_protocol_core_oqs():
    """
    Replaces the pairing operation with a post-quantum KEM
    using the high-performance 'oqs' library (liboqs C wrapper).
    """
    # Use a context manager for the KEM object
    with oqs.KeyEncapsulation("Kyber768") as kem:
        # 1. Key generation for User B
        pk_B = kem.generate_keypair()
        # The secret key is stored inside the kem object.
        
        # 2. Encapsulation (User A creates a secret for User B)
        ciphertext, shared_secret_A = kem.encap_secret(pk_B)

        # 3. Decapsulation (User B derives the secret using the stored sk)
        shared_secret_B = kem.decap_secret(ciphertext)

        if shared_secret_A != shared_secret_B:
            raise Exception("Lattice-based key agreement failed!")
        return shared_secret_A

# --- 3. Benchmarking and Comparison ---

if __name__ == "__main__":
    iterations = 100
    print(f"Using 'cryptography' (for standard ECC) and 'oqs' (for lattices).")
    print(f"Running benchmarks ({iterations} iterations each)...\n")

    # Time the standard ECC core
    original_time = timeit.timeit(
        'standard_ecc_core_cryptography()',
        setup='from __main__ import standard_ecc_core_cryptography',
        number=iterations
    )
    avg_original_time_ms = (original_time / iterations) * 1000

    # Time the OQS lattice-based core
    modified_time = timeit.timeit(
        'lattice_modified_protocol_core_oqs()',
        setup='from __main__ import lattice_modified_protocol_core_oqs',
        number=iterations
    )
    avg_modified_time_ms = (modified_time / iterations) * 1000
    
    print("--- PERFORMANCE DIFFERENCE ---")
    print(f"Standard ECC Core (cryptography):   {avg_original_time_ms:.4f} ms")
    print(f"Lattice-Based Core (oqs):         {avg_modified_time_ms:.4f} ms")
    print("--------------------------------\n")
    
    # Analysis
    if avg_modified_time_ms < avg_original_time_ms:
        ratio = avg_original_time_ms / avg_modified_time_ms
        print(f"✅ The lattice-based core is approximately {ratio:.2f} times FASTER and is POST-QUANTUM SECURE.")
    else:
        ratio = avg_modified_time_ms / avg_original_time_ms
        print(f"✅ The lattice-based core is POST-QUANTUM SECURE, with a performance difference of {ratio:.2f}x.")