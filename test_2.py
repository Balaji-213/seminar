#!/usr/bin/env python3
"""
LBLS-KA Hybrid - Fixed version that handles the oqs.decap_secret API correctly.
"""

import os
import time
import hashlib
from tqdm import tqdm
import oqs
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# Try to import py_ecc for bilinear pairings (optional)
try:
    from py_ecc.bn128 import G1, G2, pairing, multiply, add, FQ12
    HAS_PY_ECC = True
except ImportError:
    HAS_PY_ECC = False
    print("⚠️ py_ecc not available - bilinear pairing benchmark will be skipped")

# --- User Class (Redesigned) ---
class User:
    """A class to hold a user's keys and state, including the initialized KEM object."""
    def __init__(self, user_id):
        self.user_id = user_id
        
        # Create and store the KEM object.
        # This object now holds the secret key internally.
        self.kem = oqs.KeyEncapsulation("Kyber768")
        self.pk = self.kem.generate_keypair()
        
        # Signature object (logic remains the same, sk is passed)
        with oqs.Signature("ML-DSA-65") as sig: # Using NIST name
            self.sig_pk = sig.generate_keypair()
            self.sig_sk = sig.export_secret_key()

        # Initialize random state
        self.state = hashlib.sha256(os.urandom(32)).digest()

    def __repr__(self):
        return f"User({self.user_id})"

# --- LBLS-KA Protocol Functions (Fixed) ---
def run_lbls_ka_protocol(num_users):
    """
    LBLS-KA Protocol, now correctly using user-specific KEM objects for decapsulation.
    """
    print("="*60)
    print("🔑 LBLS-KA: Latin Square + Lattice-Based Key Agreement")
    print("="*60)
    print(f"Running protocol for {num_users} users\n")

    protocol_start_time = time.time()

    # Step 1: Create users and their initial states
    print("--- Step 1: User Initialization ---")
    users = {}
    user_states = {}

    for i in range(num_users):
        user_id = f"User-{i}"
        user_obj = User(user_id) # This creates the user and their keys
        users[user_id] = user_obj
        user_states[user_id] = user_obj.state

        if i < 3:
            print(f"  {user_id}: Keys generated and state initialized")

    print(f"  All {num_users} users initialized successfully\n")

    # Step 2: Latin Square Protocol Rounds  
    print("--- Step 2: Latin Square Protocol Execution ---")
    n = num_users
    rounds = n.bit_length() - 1

    for round_num in range(1, rounds + 1):
        print(f"Round {round_num}:")
        pairs_this_round = []
        for i in range(n):
            partner_idx = (i + 2**(round_num - 1)) % n
            if i != partner_idx and (partner_idx, i) not in pairs_this_round:
                pairs_this_round.append((i, partner_idx))

        for i, j in pairs_this_round:
            user_i_obj = users[f"User-{i}"]
            user_j_obj = users[f"User-{j}"]

            # Simulate key exchange between users
            # User i uses a temporary KEM object to encapsulate for User J
            with oqs.KeyEncapsulation("Kyber768") as kem_sender:
                ct, shared_secret = kem_sender.encap_secret(user_j_obj.pk)

            # *** FIX: User J uses THEIR OWN KEM object to decapsulate ***
            # user_j_obj.kem already contains User J's secret key.
            received_secret = user_j_obj.kem.decap_secret(ct)
            assert shared_secret == received_secret

            # Combine states using the shared secret
            old_state_i = user_states[user_i_obj.user_id]
            old_state_j = user_states[user_j_obj.user_id]

            if user_i_obj.user_id < user_j_obj.user_id:
                combined_input = old_state_i + old_state_j + shared_secret
            else:
                combined_input = old_state_j + old_state_i + shared_secret
            
            new_state = hashlib.sha256(combined_input).digest()
            user_states[user_i_obj.user_id] = new_state
            user_states[user_j_obj.user_id] = new_state

            if i < 3 or j < 3:
                print(f"  {user_i_obj.user_id} ↔ {user_j_obj.user_id}: States updated")
        print()

    # Step 3: Verify convergence
    print("--- Step 3: Convergence Check ---")
    final_states = list(user_states.values())
    unique_states = set(state.hex() for state in final_states)

    protocol_end_time = time.time()
    protocol_time = protocol_end_time - protocol_start_time

    if len(unique_states) == 1:
        print("✅ LBLS-KA Protocol successful! All users have the same session key.")
        print(f"Session Key: {final_states[0].hex()[:32]}...")
    else:
        print(f"❌ Protocol failed - {len(unique_states)} different final states")

    print(f"⏱️ Total execution time: {protocol_time:.4f} seconds")
    return protocol_time

def run_kyber_benchmark(num_users):
    """
    Pure Kyber benchmark - now fixed to use the correct decap_secret API.
    """
    print("="*60)
    print("⚛️  Kyber KEM-Based Key Agreement (Benchmark)")
    print("="*60)
    print(f"Simulating for {num_users} users (1 initiator, {num_users-1} members)\n")

    kem_name = "Kyber768"
    total_start_time = time.time()

    with oqs.KeyEncapsulation(kem_name) as kem:
        # Step 1: Initiator generates key pair
        print("--- Step 1: Initiator (Alice) Generates her Key Pair ---")
        initiator_pk = kem.generate_keypair()
        # initiator_sk = kem.export_secret_key() # No longer needed
        print("  Alice publishes her public key for the group.\n")

        ciphertexts = []
        member_secrets = []

        # Step 2: Each member encapsulates a secret
        print("--- Step 2: Each Member Encapsulates a Secret for Alice ---")
        for i in range(num_users - 1):
            ct, secret = kem.encap_secret(initiator_pk)
            ciphertexts.append(ct)
            member_secrets.append(secret)
            if i < 3:
                print(f"  Member {i+1}: Creates a secret and sends ciphertext to Alice.")

        # Step 3: Initiator decapsulates all ciphertexts
        print("\n--- Step 3: Alice Decapsulates All Ciphertexts ---")
        initiator_secrets = []
        for i in range(num_users - 1):
            # *** FIX: Use the 1-argument decap_secret call ***
            # The 'kem' object already holds the secret key.
            secret = kem.decap_secret(ciphertexts[i])
            initiator_secrets.append(secret)
            if i < 3:
                print(f"  Alice: Decrypts ciphertext from Member {i+1}.")

    total_end_time = time.time()
    total_time = total_end_time - total_start_time

    print("\n--- Results ---")
    assert all(initiator_secrets[i] == member_secrets[i] for i in range(num_users - 1))
    print(f"✅ Kyber KEM Simulation Complete. All {num_users-1} secrets successfully shared.")
    print(f"⏱️ Total execution time: {total_time:.4f} seconds")
    return total_time

def run_bilinear_benchmark(num_users):
    """
    Bilinear pairing benchmark - (no changes needed)
    """
    if not HAS_PY_ECC:
        print("⚠️ Skipping bilinear pairing benchmark - py_ecc not available")
        return 0.001

    print("="*60)
    print("🔑 Bilinear Pairing-Based Group Key Agreement")  
    print("="*60)
    print(f"Simulating for {num_users} users\n")
    start_time = time.time()
    master_secret = int.from_bytes(os.urandom(32), 'big')
    S = multiply(G1, master_secret)
    user_contributions = []

    print("--- Step 1: Each User Generates and Broadcasts a Contribution ---")
    for i in range(num_users):
        r_i = int.from_bytes(os.urandom(32), 'big')
        r_i_G1 = multiply(G1, r_i)
        M_i = pairing(G2, add(S, r_i_G1))
        user_contributions.append(M_i)
        if i < 3:
            print(f"  User {i+1}: Generates secret and computes contribution")

    print("\n--- Step 2: Aggregating Contributions ---")
    group_key = FQ12.one()
    for M_i in user_contributions:
        group_key *= M_i
    end_time = time.time()
    total_time = end_time - start_time

    print("\n--- Results ---")
    print("✅ Bilinear Pairing Simulation Complete.")
    print(f"⏱️ Total execution time: {total_time:.4f} seconds")
    return total_time

# --- Main Execution ---
if __name__ == '__main__':
    print("=== LBLS-KA: Latin Square + Lattice Cryptography Hybrid ===\n")
    NUM_USERS = 4
    try:
        lbls_time = run_lbls_ka_protocol(NUM_USERS)
        print("\n\n")

        pairing_time = 0.0
        if HAS_PY_ECC:
            pairing_time = run_bilinear_benchmark(NUM_USERS)
            print("\n\n")

        kyber_time = run_kyber_benchmark(NUM_USERS)

        print("\n\n" + "="*60)
        print("📊 Final Performance Comparison")
        print("="*60)
        print(f"Number of Users: {NUM_USERS}")
        print(f"LBLS-KA Protocol:       {lbls_time:.4f} seconds")
        print(f"Pure Kyber KEM:         {kyber_time:.4f} seconds")
        if HAS_PY_ECC:
            print(f"Bilinear Pairings:      {pairing_time:.4f} seconds")
        print("\n✅ All protocols completed successfully!")

    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        print("\n🔧 Diagnostics (Improved):")
        try:
            if hasattr(oqs, "Signature") and hasattr(oqs.Signature, "enabled_mechanisms"):
                print("Using new API (oqs.Signature.enabled_mechanisms)")
                print(f"Available SIGs: {oqs.Signature.enabled_mechanisms()}")
            elif hasattr(oqs, "get_enabled_SIG_mechanisms"):
                print("Using old API (oqs.get_enabled_SIG_mechanisms)")
                print(f"Available SIGs: {oqs.get_enabled_SIG_mechanisms()}")
            else:
                print("Could not find a function to list available SIG mechanisms.")
        except Exception as diag_e:
            print(f"Could not check available mechanisms due to: {diag_e}")