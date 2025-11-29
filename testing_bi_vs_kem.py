import timeit
import oqs
import os

# Imports for the ECC implementation using the 'cryptography' library
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --- 1. Standard ECC Key Agreement (ECDH) ---

def ecc_protocol_core_cryptography():
    """
    Simulates a standard 2-party key agreement using Elliptic Curve
    Diffie-Hellman (ECDH) with the 'cryptography' library.
    """
    # 1. Both parties generate their own private/public key pairs
    private_key_A = ec.generate_private_key(ec.SECP384R1())
    public_key_A = private_key_A.public_key()
    
    private_key_B = ec.generate_private_key(ec.SECP384R1())
    public_key_B = private_key_B.public_key()

    # 2. Both parties derive the same shared secret.
    shared_secret_A = private_key_A.exchange(ec.ECDH(), public_key_B)
    shared_secret_B = private_key_B.exchange(ec.ECDH(), public_key_A)

    if shared_secret_A != shared_secret_B:
        raise Exception("ECDH key agreement failed!")
        
    # 3. Derive a final key from the shared secret using a KDF.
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
    Simulates a post-quantum key agreement using a KEM
    with the high-performance 'oqs' library.
    """
    with oqs.KeyEncapsulation("Kyber768") as kem:
        pk_B = kem.generate_keypair()
        ciphertext, shared_secret_A = kem.encap_secret(pk_B)
        shared_secret_B = kem.decap_secret(ciphertext)
        if shared_secret_A != shared_secret_B:
            raise Exception("Lattice-based key agreement failed!")
        return shared_secret_A

# --- 3. Benchmarking and Comparison ---

if __name__ == "__main__":
    # Set the number of iterations for the benchmark
    iterations = 1000
    
    print(f"Using 'cryptography' (for ECC) and 'oqs' (for lattices).")
    print(f"Running benchmarks ({iterations} iterations each)...\n")

    # Time the ECDH core
    ecc_time = timeit.timeit(
        'ecc_protocol_core_cryptography()',
        setup='from __main__ import ecc_protocol_core_cryptography',
        number=iterations
    )
    avg_ecc_time_ms = (ecc_time / iterations) * 1000

    # Time the OQS KEM core
    kem_time = timeit.timeit(
        'lattice_modified_protocol_core_oqs()',
        setup='from __main__ import lattice_modified_protocol_core_oqs',
        number=iterations
    )
    avg_kem_time_ms = (kem_time / iterations) * 1000
    
    print("--- PERFORMANCE DIFFERENCE ---")
    print(f"Standard ECC Core (ECDH via 'cryptography'):   {avg_ecc_time_ms:.4f} ms")
    print(f"Post-Quantum Core (KEM via 'oqs'):           {avg_kem_time_ms:.4f} ms")
    print("--------------------------------\n")
    
    # Analysis
    if avg_kem_time_ms < avg_ecc_time_ms:
        ratio = avg_ecc_time_ms / avg_kem_time_ms
        print(f"✅ The post-quantum KEM is approximately {ratio:.2f} times FASTER and is quantum-secure.")
    else:
        ratio = avg_kem_time_ms / avg_ecc_time_ms
        print(f"✅ The post-quantum KEM is quantum-secure, with a performance difference of {ratio:.2f}x.")