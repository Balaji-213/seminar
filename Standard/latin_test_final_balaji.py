#!/usr/bin/env python3
"""
LBLS-KA: Latin-Based Lattice Square Key Agreement Protocol
(Lattice-Based Implementation using Standardized Libraries)

Based on: "A Novel Key Agreement Protocol Applying Latin Square 
for Cloud Data Sharing" by Jian Shen et al.

Standardized Libraries:
- oqs: NIST-standardized post-quantum cryptography
- cryptography: Standard ECC operations
"""

import os
import time
import hashlib
from tqdm import tqdm
import oqs
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# --- Configuration ---
USE_LATIN = True
DEBUG_MODE = True
DEBUG_SHOW_N = 4

# OQS algorithms (NIST standards)
KYBER_MECHANISM = "ML-KEM-768"  # NIST Level 3 (Kyber768)
DILITHIUM_MECHANISM = "ML-DSA-87"  # NIST Level 5 (Dilithium5)

# For comparison with original pairing-based approach
ECC_CURVE = ec.SECP256R1()  # Standard NIST P-256 curve


# --- User Class ---
class User:
    """Represents a user in the Latin square-based key agreement."""
    
    def __init__(self, user_id, index):
        self.user_id = user_id
        self.index = index
        
        # Kyber keys (NIST-standardized KEM)
        self.kem = oqs.KeyEncapsulation(KYBER_MECHANISM)
        self.pk = self.kem.generate_keypair()
        
        # Dilithium keys (NIST-standardized signatures)
        self.sig = oqs.Signature(DILITHIUM_MECHANISM)
        self.sig_pk = self.sig.generate_keypair()
        
        # Short-term secret (selected each session)
        self.short_term_secret = os.urandom(32)
        
        # Part-key (user's contribution to session key)
        self.part_key = None
        
        # Message parameters for each round
        self.M = {}  # M[k] stores message parameter for round k

    def encapsulate(self, peer_public_key):
        """Encapsulate a shared secret using peer's public key."""
        # Use a new object for encapsulation to ensure thread safety if scaled
        with oqs.KeyEncapsulation(KYBER_MECHANISM) as kem:
            ciphertext, shared_secret = kem.encap_secret(peer_public_key)
            return shared_secret, ciphertext

    def decapsulate(self, ciphertext):
        """Decapsulate shared secret using our private key."""
        # Use our own stateful kem object
        shared_secret = self.kem.decap_secret(ciphertext)
        return shared_secret

    def sign(self, message):
        """Sign a message."""
        # Use our own stateful sig object
        return self.sig.sign(message)

    def verify_signature(self, message, signature, public_key):
        """Verify a signature using peer's public key."""
        # Use a new object for verification
        with oqs.Signature(DILITHIUM_MECHANISM) as sig_verifier:
            try:
                return sig_verifier.verify(message, signature, public_key)
            except Exception:
                return False

    def __repr__(self):
        return f"User({self.user_id}, idx={self.index})"

    def cleanup(self):
        """Clean up OQS objects."""
        if hasattr(self, 'kem') and self.kem:
            self.kem.free()
            self.kem = None
        if hasattr(self, 'sig') and self.sig:
            self.sig.free()
            self.sig = None

    def __del__(self):
        # Ensure cleanup on garbage collection
        self.cleanup()


# --- Latin Square Construction (Algorithm 1 from paper) ---

def construct_latin_square(t):
    """
    Construct 2^t × 2^t cyclic Latin square.
    L[i][j] = (i + j) mod 2^t
    """
    size = 2 ** t
    L = [[0] * size for _ in range(size)]
    
    for i in range(size):
        for j in range(size):
            L[i][j] = (i + j) % size
    
    return L


def latin_square_permutation(data, row_index, n_users):
    """
    Apply Latin square permutation to data based on sender's row.
    """
    if not USE_LATIN:
        return data
    
    # Get permutation for this user's row
    perm = [(row_index + j) % n_users for j in range(n_users)]
    
    # Apply blockwise permutation
    block_size = len(perm)
    data_len = len(data)
    out = bytearray(data_len)
    
    for block_start in range(0, data_len, block_size):
        for k in range(block_size):
            src_pos = block_start + perm[k]
            dst_pos = block_start + k
            if src_pos < data_len and dst_pos < data_len:
                out[dst_pos] = data[src_pos]
            else:
                out[dst_pos % data_len] = data[src_pos % data_len]
    
    return bytes(out)


# --- Utility Functions ---

def expand_kdf(key_bytes, desired_len, salt=None):
    """
    KDF using HKDF (standardized).
    *** FIXED: Removed random salt generation to make KDF deterministic. ***
    """
    # if salt is None:
    #     salt = os.urandom(16)  # <-- BUG: This creates a different salt for sender and receiver
    
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=desired_len,
        salt=None, # <-- FIX: Explicitly use None (or a fixed string) for deterministic output
        info=b'lbls-ka-key-expansion',
    )
    return hkdf.derive(key_bytes)


def hash_to_scalar(data):
    """Hash data to a scalar value using SHA-256."""
    return hashlib.sha256(data).digest()


def xor_bytes(b1, b2):
    """XOR two byte strings of equal length."""
    return bytes(a ^ b for a, b in zip(b1, b2))


def print_round_state(users, k, show_n=4):
    """Print the state of first few users after round k."""
    print(f"\n  Round {k} state (first {show_n} users):")
    for i in range(min(show_n, len(users))):
        if k in users[i].M:
            print(f"    User-{i}: M[{k}] = {users[i].M[k].hex()[:16]}...")
        else:
            print(f"    User-{i}: M[{k}] = NOT SET")
    print()


# --- ECC-based comparison functions ---

def benchmark_ecc_key_exchange():
    """
    Benchmark traditional ECDH key exchange.
    *** FIXED: Use separate HKDF objects for each derivation. ***
    """
    # Generate key pairs
    private_key_a = ec.generate_private_key(ECC_CURVE)
    public_key_a = private_key_a.public_key()
    
    private_key_b = ec.generate_private_key(ECC_CURVE)
    public_key_b = private_key_b.public_key()
    
    # Perform key exchange
    shared_key_a = private_key_a.exchange(ec.ECDH(), public_key_b)
    shared_key_b = private_key_b.exchange(ec.ECDH(), public_key_a)
    
    # Derive final key
    hkdf_a = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'ecc-key-exchange',
    )
    key_a = hkdf_a.derive(shared_key_a)
    
    # --- FIX: Must use a new HKDF object ---
    hkdf_b = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'ecc-key-exchange',
    )
    key_b = hkdf_b.derive(shared_key_b)
    
    return key_a == key_b


def benchmark_original_pairing_concept():
    """
    Simulate the original pairing concept using ECC operations.
    In the original paper: m_i = ê(G, v_i^(s_i * e_i))
    Here we simulate with ECDH-like operations.
    """
    # Generate "pairing-like" parameters using ECC
    private_key = ec.generate_private_key(ECC_CURVE)
    public_key = private_key.public_key()
    
    # Simulate part-key generation
    secret_scalar = ec.generate_private_key(ECC_CURVE).private_numbers().private_value
    part_key_input = secret_scalar.to_bytes(32, 'big') + public_key.public_bytes(
        encoding=ec._serialization.Encoding.X962,
        format=ec._serialization.PublicFormat.UncompressedPoint
    )
    
    part_key = hashlib.sha256(part_key_input).digest()
    return part_key


# --- LBLS-KA Protocol Implementation ---

def run_lbls_ka_protocol(users):
    """
    Latin-Based Lattice Square Key Agreement Protocol
    
    Parameters:
    - users: List of User objects
    
    Returns:
    - session_key: Common session key (32 bytes)
    """
    n_users = len(users)
    if n_users < 2:
        raise ValueError("Need at least 2 users")
    
    # Calculate t = ⌈log₂(n)⌉
    t = (n_users - 1).bit_length()
    total_size = 2 ** t
    
    print("="*70)
    print(f"LBLS-KA Protocol (Standardized Libraries)")
    print(f"Users: {n_users} (structure size: {total_size})")
    print(f"Rounds: {t}")
    print(f"PQ Algorithms: {KYBER_MECHANISM} + {DILITHIUM_MECHANISM}")
    print(f"Latin Square: {'ENABLED' if USE_LATIN else 'DISABLED'}")
    print("="*70)
    
    # Add virtual users (cloud) if needed
    virtual_users_needed = total_size - n_users
    if virtual_users_needed > 0:
        print(f"\nAdding {virtual_users_needed} virtual users (cloud)")
        for v in range(virtual_users_needed):
            virtual_user = User(f"Cloud-{v}", n_users + v)
            users.append(virtual_user)
    
    # Construct Latin square
    latin_square = construct_latin_square(t)
    
    if DEBUG_MODE:
        print("\nLatin Square structure:")
        for i in range(min(4, total_size)):
            print(f"  Row {i}: {latin_square[i][:8]}...")
        print()
    
    # --- Initial Phase ---
    print("\n--- Initial Phase ---")
    print("Generating part-keys for all users...\n")
    
    for user in users:
        # Apply Latin square permutation to short-term secret
        permuted_secret = latin_square_permutation(
            user.short_term_secret, 
            user.index, 
            total_size
        )
        
        # Generate part-key: Hash of permuted secret and public key info
        part_key_input = permuted_secret + user.pk
        user.part_key = hash_to_scalar(part_key_input)
        
        # Initialize M[0] = part_key for round 1
        user.M[0] = user.part_key
        
        if DEBUG_MODE and user.index < DEBUG_SHOW_N:
            print(f"{user.user_id}: part_key = {user.part_key.hex()[:16]}...")
    
    # --- Key Agreement Phase (t rounds) ---
    print("\n--- Key Agreement Phase ---")
    
    for k in range(1, t + 1):
        distance = 2 ** (k - 1)
        print(f"\nRound {k}: distance = {distance}")
        
        # Store messages for this round
        round_messages = {}
        
        for i in range(total_size):
            sender = users[i]
            
            # Send to <i - distance>
            partner_idx = (i - distance) % total_size
            partner = users[partner_idx]
            
            # Prepare message to send
            if k == 1:
                message_to_send = sender.part_key
            else:
                message_to_send = sender.M[k-1]
            
            # Encrypt message using Kyber
            shared_secret, ciphertext = sender.encapsulate(partner.pk)
            
            # Derive encryption key
            enc_key = expand_kdf(shared_secret, len(message_to_send))
            
            # Encrypt message (XOR)
            encrypted_msg = xor_bytes(message_to_send, enc_key)
            
            # Sign the ciphertext for authentication
            signature = sender.sign(ciphertext + encrypted_msg)
            
            # Store message for delivery
            round_messages[(i, partner_idx)] = {
                'ciphertext': ciphertext,
                'encrypted_msg': encrypted_msg,
                'signature': signature,
                'sender_pk': sender.sig_pk,
                'sender': sender,
                'message': message_to_send
            }
        
        # Deliver messages and compute M_{i,k}
        for i in range(total_size):
            receiver = users[i]
            
            # Receive from <i + distance>
            sender_idx = (i + distance) % total_size
            msg_data = round_messages[(sender_idx, i)]
            
            # Verify signature
            if not receiver.verify_signature(
                msg_data['ciphertext'] + msg_data['encrypted_msg'],
                msg_data['signature'],
                msg_data['sender_pk']
            ):
                raise Exception(f"Signature verification failed: User-{sender_idx} -> User-{i}")
            
            # Decrypt message using Kyber
            shared_secret = receiver.decapsulate(msg_data['ciphertext'])
            dec_key = expand_kdf(shared_secret, len(msg_data['encrypted_msg']))
            decrypted_msg = xor_bytes(msg_data['encrypted_msg'], dec_key)
            
            # Compute M_{i,k} with associative/commutative XOR
            if k == 1:
                receiver.M[k] = xor_bytes(receiver.M[0], decrypted_msg)
            else:
                receiver.M[k] = xor_bytes(receiver.M[k-1], decrypted_msg)
            
            if DEBUG_MODE and receiver.index < DEBUG_SHOW_N:
                print(f"  {receiver.user_id}: M[{k}] = {receiver.M[k].hex()[:16]}...")
    
    # --- Final Key Derivation ---
    print("\n--- Final Key Derivation ---")
    
    # Remove virtual users before checking
    real_users = users[:n_users]
    
    session_keys = {}
    for user in real_users:
        session_keys[user.user_id] = user.M[t]
    
    # Verify all users have same key
    first_key = list(session_keys.values())[0]
    
    print("\n" + "="*70)
    print("Final Key Verification")
    print("="*70)
    
    success = all(k == first_key for k in session_keys.values())
    
    if success:
        print("✅ SUCCESS: All users derived the same session key!")
        print(f"\nSession Key: {first_key.hex()}")
        
        # Derive final session key with KDF
        final_session_key = expand_kdf(first_key, 32, salt=b'lbls-ka-session-key')
        print(f"Final Session Key (KDF): {final_session_key.hex()}")
        
        print(f"\nProtocol Properties:")
        print(f"  - Real Users: {n_users}")
        print(f"  - Virtual Users: {virtual_users_needed}")
        print(f"  - Rounds: {t}")
        print(f"  - PQ Algorithms: {KYBER_MECHANISM} + {DILITHIUM_MECHANISM}")
        print(f"  - Communication Complexity: O(n log n)")
        print(f"  - Computation Complexity: O(log n) per user")
        print(f"  - Post-Quantum Secure: ✓")
        print(f"  - Latin Square Mixing: {'✓' if USE_LATIN else '✗'}")
        
        # Cleanup
        for user in users:
            user.cleanup()
            
        return final_session_key
    else:
        print("❌ FAILURE: Users have different keys!")
        for uid, k in session_keys.items():
            print(f"  {uid}: {k.hex()[:32]}...")
        
        # Cleanup even on failure
        for user in users:
            user.cleanup()
            
        raise Exception("Key agreement failed!")


# --- Benchmarking ---

def benchmark_pq_operations():
    """Benchmark post-quantum operations."""
    # Key generation
    with oqs.KeyEncapsulation(KYBER_MECHANISM) as kem:
        pk = kem.generate_keypair()
    
    with oqs.Signature(DILITHIUM_MECHANISM) as sig:
        sig_pk = sig.generate_keypair()
    
    # Encapsulation/Decapsulation
    with oqs.KeyEncapsulation(KYBER_MECHANISM) as kem1:
        pk1 = kem1.generate_keypair()
        
        with oqs.KeyEncapsulation(KYBER_MECHANISM) as kem2:
            ciphertext, shared_secret = kem2.encap_secret(pk1)
        
        shared_secret2 = kem1.decap_secret(ciphertext)
    
    # Sign/Verify
    with oqs.Signature(DILITHIUM_MECHANISM) as sig1:
        sig_pk1 = sig1.generate_keypair()
        message = b"test message"
        signature = sig1.sign(message)
    
        with oqs.Signature(DILITHIUM_MECHANISM) as sig2:
            valid = sig2.verify(message, signature, sig_pk1)
    
    return valid and shared_secret == shared_secret2


# --- Main Execution ---

if __name__ == "__main__":
    print("\n" + "="*70)
    print("LATIN-BASED LATTICE SQUARE KEY AGREEMENT")
    print("Standardized Libraries (OQS + cryptography)")
    print("="*70)
    
    # Test with different group sizes
    test_sizes = [8, 16, 32, 64, 128, 256, 512]
    
    for n in test_sizes:
        print("\n" + "█"*70)
        print(f"Testing with {n} users")
        print("█"*70)
        
        # We must re-import user_group for each run to avoid cleanup issues
        user_group = [User(f"User-{i}", i) for i in range(n)]
        
        try:
            start_time = time.time()
            session_key = run_lbls_ka_protocol(user_group)
            end_time = time.time()
            
            print(f"\n✓ Protocol completed in {end_time - start_time:.4f} seconds")
            print(f"  Session key established for {n} users\n")
            
        except Exception as e:
            print(f"\n✗ Protocol failed for {n} users: {e}\n")
            # Explicitly clean up user objects on failure before next loop
            for user in user_group:
                user.cleanup()
        
        time.sleep(1)  # Brief pause between tests
    
    # Performance Benchmark
    print("\n" + "="*70)
    print("PERFORMANCE BENCHMARK")
    print("="*70)
    
    # iterations = 5
    
    # print(f"\nBenchmarking ECC Operations ({iterations} iterations)...")
    # ecc_times = []
    # for _ in tqdm(range(iterations), desc="ECC"):
    #     start = time.perf_counter()
    #     benchmark_ecc_key_exchange()
    #     ecc_times.append(time.perf_counter() - start)
    # avg_ecc_ms = (sum(ecc_times) / iterations) * 1000
    
    # print(f"\nBenchmarking Post-Quantum Operations ({iterations} iterations)...")
    # pq_times = []
    # for _ in tqdm(range(iterations), desc="PQ Crypto"):
    #     start = time.perf_counter()
    #     benchmark_pq_operations()
    #     pq_times.append(time.perf_counter() - start)
    # avg_pq_ms = (sum(pq_times) / iterations) * 1000
    
    # print("\n" + "="*70)
    # print("BENCHMARK RESULTS")
    # print("="*70)
    # print(f"ECC (NIST P-256):           {avg_ecc_ms:>10.4f} ms")
    # print(f"Post-Quantum ({KYBER_MECHANISM}):    {avg_pq_ms:>10.4f} ms") # Use var
    # print("-"*70)
    
    # if avg_pq_ms < avg_ecc_ms:
    #     ratio = avg_ecc_ms / avg_pq_ms
    #     print(f"✅ Post-quantum is {ratio:.2f}x FASTER")
    # else:
    #     ratio = avg_pq_ms / avg_ecc_ms
    #     print(f"✅ Post-quantum provides quantum resistance (overhead: {ratio:.2f}x)")
    
   
    print("SECURITY SUMMARY")
    print("="*70)
    print("🔒 NIST-Standardized Algorithms:")
    print(f"   - KEM: {KYBER_MECHANISM} (Level 3)")
    print(f"   - Signatures: {DILITHIUM_MECHANISM} (Level 5)")
    print("🔒 Protocol Features:")
    print("   - Post-quantum security")
    print("   - Authentication via digital signatures")
    print("   - Forward secrecy (ephemeral keys)")
    print("   - Latin square mixing for additional entropy")
    print("   - Standardized key derivation (HKDF)")
    
    print("\n" + "="*70 + "\n")