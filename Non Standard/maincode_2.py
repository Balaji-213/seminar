#!/usr/bin/env python3
"""
LBLS-KA: Latin-Based Lattice Square Key Agreement Protocol
(Lattice-Based Implementation)

Based on: "A Novel Key Agreement Protocol Applying Latin Square 
for Cloud Data Sharing" by Jian Shen et al.

Original: Uses Weil pairing (bilinear map)
This Implementation: Replaces pairing with Kyber + Dilithium (post-quantum)

Protocol Structure:
- Cyclic Latin Square (2^t × 2^t) for communication pattern
- t = ⌈log₂(n)⌉ rounds
- Each user sends to specific partners based on Latin square
- Complexity: O(n log n) communication, O(log n) computation per user
"""

import os
import hashlib
import time
from tqdm import tqdm

# Lattice-based crypto libraries
from kyber_py.ml_kem import ML_KEM_768 as Kyber
from dilithium_py.ml_dsa import ML_DSA_65 as Dilithium

# For comparison with original pairing-based approach
from py_ecc.bls12_381 import G1, G2, pairing, multiply


# --- Configuration ---
USE_LATIN = True
DEBUG_MODE = True  # Enable to see detailed round information
DEBUG_SHOW_N = 4


# --- User Class ---
class User:
    """Represents a user in the Latin square-based key agreement."""
    def __init__(self, user_id, index):
        self.user_id = user_id
        self.index = index
        
        # Kyber keys (lattice-based KEM)
        self.pk, self.sk = Kyber.keygen()
        
        # Dilithium keys (lattice-based signatures)
        self.sig_pk, self.sig_sk = Dilithium.keygen()
        
        # Short-term secret (selected each session)
        self.short_term_secret = os.urandom(32)
        
        # Part-key (user's contribution to session key)
        self.part_key = None
        
        # Message parameters for each round
        self.M = {}  # M[k] stores message parameter for round k

    def __repr__(self):
        return f"User({self.user_id}, idx={self.index})"


# --- Latin Square Construction (Algorithm 1 from paper) ---

def construct_latin_square(t):
    """
    Construct 2^t × 2^t cyclic Latin square.
    L[i][j] = (i + j) mod 2^t
    
    This is Algorithm 1 from the paper.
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
    This provides additional mixing beyond the lattice operations.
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

def expand_kdf(key_bytes, desired_len):
    """KDF using SHA-256 in counter mode."""
    if len(key_bytes) >= desired_len:
        return key_bytes[:desired_len]
    out = bytearray()
    ctr = 0
    while len(out) < desired_len:
        out.extend(hashlib.sha256(key_bytes + ctr.to_bytes(4, 'big')).digest())
        ctr += 1
    return bytes(out[:desired_len])


def hash_to_scalar(data):
    """Hash data to a scalar value (for part-key generation)."""
    return hashlib.sha256(data).digest()


# --- NEW FUNCTION ---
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


# --- LBLS-KA Protocol Implementation ---

def run_lbls_ka_protocol(users):
    """
    Latin-Based Lattice Square Key Agreement Protocol
    
    Follows the structure from the paper:
    1. Initial Phase: Setup and part-key generation
    2. Key Agreement Phase: t rounds of message exchange
    3. Final key derivation
    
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
    print(f"LBLS-KA Protocol (Lattice-Based Implementation)")
    print(f"Users: {n_users} (structure size: {total_size})")
    print(f"Rounds: {t}")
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
        # In the original paper: m_i = ê(G, v_i^(s_i * e_i))
        # In lattice version: We use hash of (short_term_secret || public_key)
        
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
        
        # CRITICAL: Each user sends to their partner at -distance
        # so they can receive from +distance, as per the paper.
        for i in range(total_size):
            sender = users[i]
            
            # Send to <i - distance>
            partner_idx = (i - distance) % total_size
            partner = users[partner_idx]
            
            # Prepare message to send
            if k == 1:
                # Round 1: Send part_key
                message_to_send = sender.part_key
            else:
                # Round k (k≥2): Send M_{i,k-1}
                message_to_send = sender.M[k-1]
            
            # Encrypt message using Kyber
            shared_secret, ciphertext = Kyber.encaps(partner.pk)
            
            # Derive encryption key
            enc_key = expand_kdf(shared_secret, len(message_to_send))
            
            # Encrypt message (XOR)
            encrypted_msg = bytes(a ^ b for a, b in zip(message_to_send, enc_key))
            
            # Sign the ciphertext for authentication
            signature = Dilithium.sign(sender.sig_sk, ciphertext + encrypted_msg)
            
            # Store message for delivery (sender_idx -> receiver_idx)
            round_messages[(i, partner_idx)] = {
                'ciphertext': ciphertext,
                'encrypted_msg': encrypted_msg,
                'signature': signature,
                'sender': sender,
                'message': message_to_send  # Store original for debugging
            }
        
        # Deliver messages and compute M_{i,k}
        for i in range(total_size):
            receiver = users[i]
            
            # Receive from <i + distance>
            sender_idx = (i + distance) % total_size
            
            # Get message from sender
            msg_data = round_messages[(sender_idx, i)]
            sender = msg_data['sender']
            
            # Verify signature
            if not Dilithium.verify(
                sender.sig_pk, 
                msg_data['ciphertext'] + msg_data['encrypted_msg'],
                msg_data['signature']
            ):
                raise Exception(f"Signature verification failed: {sender} -> {receiver}")
            
            # Decrypt message using Kyber
            shared_secret = Kyber.decaps(receiver.sk, msg_data['ciphertext'])
            dec_key = expand_kdf(shared_secret, len(msg_data['encrypted_msg']))
            decrypted_msg = bytes(a ^ b for a, b in zip(msg_data['encrypted_msg'], dec_key))
            
            # --- FIX: Compute M_{i,k} with associative/commutative XOR ---
            if k == 1:
                # M_{i,1} = m_i ⊕ m_{i+1}
                receiver.M[k] = xor_bytes(receiver.M[0], decrypted_msg)
            else:
                # M_{i,k} = M_{i,k-1} ⊕ M_{i+2^{k-1},k-1}
                receiver.M[k] = xor_bytes(receiver.M[k-1], decrypted_msg)
            
            if DEBUG_MODE and receiver.index < DEBUG_SHOW_N:
                print(f"  {receiver.user_id}: M[{k}] = {receiver.M[k].hex()[:16]}...")
    
    # --- Final Key Derivation ---
    print("\n--- Final Key Derivation ---")
    
    # According to paper: K = M_{i,t} for all users
    # Remove virtual users before checking
    real_users = users[:n_users]
    
    session_keys = {}
    for user in real_users:
        session_keys[user.user_id] = user.M[t].hex()
    
    # Verify all users have same key
    first_key = list(session_keys.values())[0]
    
    print("\n" + "="*70)
    print("Final Key Verification")
    print("="*70)
    
    if all(k == first_key for k in session_keys.values()):
        print("✅ SUCCESS: All users derived the same session key!")
        print(f"\nSession Key: {first_key}")
        print(f"\nProtocol Properties:")
        print(f"  - Real Users: {n_users}")
        print(f"  - Virtual Users: {virtual_users_needed}")
        print(f"  - Rounds: {t}")
        print(f"  - Communication Complexity: O(n log n)")
        print(f"  - Computation Complexity: O(log n) per user")
        print(f"  - Post-Quantum Secure: ✓ (Kyber + Dilithium)")
        print(f"  - Latin Square Mixing: {'✓' if USE_LATIN else '✗'}")
        return bytes.fromhex(first_key)
    else:
        print("❌ FAILURE: Users have different keys!")
        for uid, k in session_keys.items():
            print(f"  {uid}: {k}")
        raise Exception("Key agreement failed!")


# --- Benchmarking ---

def benchmark_pairing_based():
    """Benchmark original pairing-based approach."""
    r = int.from_bytes(os.urandom(32), 'big')
    id_A_hash = int.from_bytes(b'user_A', 'big')
    omega_A = multiply(G1, r * id_A_hash)
    sigma_A = int.from_bytes(os.urandom(32), 'big')
    id_B_hash = int.from_bytes(b'user_B', 'big')
    omega_B = multiply(G1, r * id_B_hash)
    sigma_B = int.from_bytes(os.urandom(32), 'big')
    part_key_A = pairing(G2, omega_A) ** sigma_A
    part_key_B = pairing(G2, omega_B) ** sigma_B
    session_key = part_key_A * part_key_B
    return session_key


def benchmark_lattice_based():
    """Benchmark lattice-based operations."""
    user_a = User("A", 0)
    user_b = User("B", 1)
    
    # Kyber encapsulation/decapsulation
    secret, ciphertext = Kyber.encaps(user_b.pk)
    Kyber.decaps(user_b.sk, ciphertext)
    
    # Dilithium sign/verify
    signature = Dilithium.sign(user_a.sig_sk, ciphertext)
    Dilithium.verify(user_a.sig_pk, ciphertext, signature)


# --- Main Execution ---

if __name__ == "__main__":
    print("\n" + "="*70)
    print("LATIN-BASED LATTICE SQUARE KEY AGREEMENT")
    print("Post-Quantum Implementation (Kyber + Dilithium)")
    print("="*70)
    
    # Test with different group sizes
    test_sizes = [3, 5, 7, 8, 15, 16, 30]
    
    for n in test_sizes:
        print("\n" + "█"*70)
        print(f"Testing with {n} users")
        print("█"*70 + "\n")
        
        user_group = [User(f"User-{i}", i) for i in range(n)]
        
        try:
            session_key = run_lbls_ka_protocol(user_group)
            print(f"\n✓ Protocol completed successfully for {n} users\n")
        except Exception as e:
            print(f"\n✗ Protocol failed for {n} users: {e}\n")
        
        time.sleep(0.3)
    
    # Performance Benchmark
    print("\n" + "="*70)
    print("PERFORMANCE BENCHMARK")
    print("="*70)
    
    iterations = 10
    
    print(f"\nBenchmarking Pairing-Based Operations ({iterations} iterations)...")
    pairing_times = []
    for _ in tqdm(range(iterations), desc="Pairing"):
        start = time.perf_counter()
        benchmark_pairing_based()
        pairing_times.append(time.perf_counter() - start)
    avg_pairing_ms = (sum(pairing_times) / iterations) * 1000
    
    print(f"\nBenchmarking Lattice-Based Operations ({iterations} iterations)...")
    lattice_times = []
    for _ in tqdm(range(iterations), desc="Lattice"):
        start = time.perf_counter()
        benchmark_lattice_based()
        lattice_times.append(time.perf_counter() - start)
    avg_lattice_ms = (sum(lattice_times) / iterations) * 1000
    
    print("\n" + "="*70)
    print("RESULTS")
    print("="*70)
    print(f"Pairing-Based (Weil pairing):   {avg_pairing_ms:>10.4f} ms")
    print(f"Lattice-Based (Kyber+Dil):      {avg_lattice_ms:>10.4f} ms")
    print("-"*70)
    
    if avg_lattice_ms < avg_pairing_ms:
        ratio = avg_pairing_ms / avg_lattice_ms
        print(f"✅ Lattice is {ratio:.2f}x FASTER + POST-QUANTUM SECURE")
    else:
        ratio = avg_lattice_ms / avg_pairing_ms
        print(f"✅ Lattice is POST-QUANTUM SECURE (overhead: {ratio:.2f}x)")
    
    print("\n" + "="*70)
    print("PROTOCOL COMPARISON")
    print("="*70)
    print("\nOriginal Paper (Pairing-Based):")
    print("  - Cryptography: Weil pairing on elliptic curves")
    print("  - Security: Classical security (vulnerable to quantum)")
    print("  - Part-key: m_i = ê(G, v_i^(s_i·e_i))")
    
    print("\nThis Implementation (Lattice-Based):")
    print("  - Cryptography: Kyber (KEM) + Dilithium (signatures)")
    print("  - Security: Post-quantum secure (NIST standardized)")
    print("  - Part-key: m_i = H(permute(s_i) || pk_i)")
    
    print("\nShared Properties:")
    print("  - Latin Square: 2^t × 2^t cyclic matrix")
    print("  - Rounds: t = ⌈log₂(n)⌉")
    print("  - Communication: O(n log n) messages")
    print("  - Computation: O(log n) per user")
    print("  - Flexibility: Supports any number of users")
    print("  - Authentication: All messages signed & verified")
    
    print("\n" + "="*70 + "\n")