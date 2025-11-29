import timeit
# Import the modern, reliable pairing library
from py_ecc.bls12_381 import G1, G2, pairing, multiply
import os

# Import the ML-KEM module from the kyber-py library
from kyber_py.ml_kem import ML_KEM_768

# --- 1. Original Algorithm's Core (Re-implemented with py_ecc) ---

def original_protocol_core_py_ecc():
    """
    Simulates combining two 'part-keys' using bilinear pairings,
    using the modern py_ecc library.
    """
    # Setup: The master secret 'r'
    r = int.from_bytes(os.urandom(32), 'big')
    
    # User A's keys
    id_A_hash = int.from_bytes(b'user_A', 'big')
    omega_A = multiply(G1, r * id_A_hash) 
    sigma_A = int.from_bytes(os.urandom(32), 'big') 
    
    # User B's keys
    id_B_hash = int.from_bytes(b'user_B', 'big')
    omega_B = multiply(G1, r * id_B_hash)
    sigma_B = int.from_bytes(os.urandom(32), 'big')

    # Core Operation: Create 'part-keys' using pairings.
    part_key_A = pairing(G2, omega_A) ** sigma_A
    part_key_B = pairing(G2, omega_B) ** sigma_B

    # Key Agreement: Combine part-keys.
    session_key_A = part_key_A * part_key_B
    session_key_B = part_key_B * part_key_A
    
    if session_key_A != session_key_B:
        raise Exception("Original protocol key agreement failed!")
    return session_key_A

# --- 2. Modified Algorithm with Lattice-Based Replacement (using your ML-KEM code) ---

def lattice_modified_protocol_core():
    """
    Replaces the pairing-based operation with a post-quantum
    lattice-based KEM using the 'kyber-py' ML_KEM API.
    """
    # 1. Key generation for User B
    pk_B, sk_B = ML_KEM_768.keygen()

    # 2. Encapsulation (User A creates a secret for User B)
    shared_secret_A, ciphertext = ML_KEM_768.encaps(pk_B)

    # 3. Decapsulation (User B derives the secret)
    shared_secret_B = ML_KEM_768.decaps(sk_B, ciphertext)

    if shared_secret_A != shared_secret_B:
        raise Exception("Lattice-based key agreement failed!")
    return shared_secret_A

# --- 3. Benchmarking and Comparison ---

if __name__ == "__main__":
    iterations = 100
    print(f"Using py_ecc (for pairings) and kyber-py (for lattices).")
    print(f"Running benchmarks ({iterations} iterations each)...\n")

    # Time the pairing-based core
    original_time = timeit.timeit(
        'original_protocol_core_py_ecc()',
        setup='from __main__ import original_protocol_core_py_ecc',
        number=iterations
    )
    avg_original_time_ms = (original_time / iterations) * 1000

    # Time the lattice-based core
    modified_time = timeit.timeit(
        'lattice_modified_protocol_core()',
        setup='from __main__ import lattice_modified_protocol_core',
        number=iterations
    )
    avg_modified_time_ms = (modified_time / iterations) * 1000
    
    print("--- PERFORMANCE DIFFERENCE ---")
    print(f"Pairing-Based Core (using py_ecc):      {avg_original_time_ms:.4f} ms")
    print(f"Lattice-Based Core (using kyber-py):    {avg_modified_time_ms:.4f} ms")
    print("--------------------------------\n")
    
    # Analysis
    if avg_modified_time_ms < avg_original_time_ms:
        ratio = avg_original_time_ms / avg_modified_time_ms
        print(f"✅ The lattice-based core is approximately {ratio:.2f} times FASTER and is POST-QUANTUM SECURE.")
    else:
        ratio = avg_modified_time_ms / avg_original_time_ms
        print(f"✅ The lattice-based core is POST-QUANTUM SECURE, with a performance difference of {ratio:.2f}x.")