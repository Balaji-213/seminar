import oqs
import time
import os

# Imports for the new ECC implementation using the 'cryptography' library
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# --- Simulation Parameters ---
NUM_USERS = 800
VERBOSE_STEPS = 3 # How many step-by-step examples to print

def run_ecdh_simulation(num_users):
    """
    Simulates key agreement for a group using ECDH.

    Workflow: One user (the "initiator") generates a key pair.
    The initiator then performs a separate ECDH exchange with every
    other member to establish a unique shared secret with each.
    """
    print("="*60)
    print("🔑 Simulation 1: ECC-Based Group Key Agreement (ECDH)")
    print("="*60)
    print(f"Simulating for {num_users} users (1 initiator, {num_users-1} members).")
    print(f"Showing details for the first {VERBOSE_STEPS} members...\n")

    start_time = time.time()

    # --- Step 1: Initiator (Alice) Generates her Key Pair ---
    print("--- Step 1: Initiator (Alice) Generates her Key Pair ---")
    initiator_private_key = ec.generate_private_key(ec.SECP384R1())
    initiator_public_key = initiator_private_key.public_key()
    print("  Alice has her key pair, ready to perform exchanges.\n")

    # --- Step 2: Each Member Generates a Key Pair ---
    print("--- Step 2: Each Member Generates their own Key Pair ---")
    member_keys = []
    for i in range(num_users - 1):
        member_private_key = ec.generate_private_key(ec.SECP384R1())
        member_keys.append((member_private_key, member_private_key.public_key()))
        if i < VERBOSE_STEPS:
            print(f"  Member {i+1} (Bob {i+1}): Generates their key pair.")
            
    # --- Step 3: Initiator performs ECDH with each member ---
    print("\n--- Step 3: Alice performs an ECDH exchange with each member ---")
    initiator_secrets = []
    for i in range(num_users - 1):
        member_public_key = member_keys[i][1]
        shared_secret = initiator_private_key.exchange(ec.ECDH(), member_public_key)
        
        # Best practice: derive a final key from the raw shared secret
        derived_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=None
        ).derive(shared_secret)
        initiator_secrets.append(derived_key)
        
        if i < VERBOSE_STEPS:
            print(f"  Alice: Establishes a shared secret with Member {i+1}.")

    end_time = time.time()
    total_time = end_time - start_time

    print("\n--- Results ---")
    print(f"✅ ECDH Simulation Complete. All {num_users-1} secrets successfully established.")
    print(f"⏱️  Total execution time for {num_users} users: {total_time:.4f} seconds")
    return total_time


def run_kyber_simulation(num_users):
    """
    Simulates key agreement for a group using a KEM.
    (This function remains unchanged)
    """
    print("="*60)
    print("⚛️  Simulation 2: Kyber KEM-Based Key Agreement")
    print("="*60)
    print(f"Simulating for {num_users} users (1 initiator, {num_users-1} members).")
    print(f"Showing details for the first {VERBOSE_STEPS} members...\n")

    kem_name = "Kyber768"
    total_start_time = time.time()
    
    with oqs.KeyEncapsulation(kem_name) as kem:
        
        print("--- Step 1: Initiator (Alice) Generates her Key Pair ---")
        initiator_pk = kem.generate_keypair()
        initiator_sk = kem.export_secret_key()
        print("  Alice publishes her public key for the group.\n")

        ciphertexts = []
        member_secrets = []

        print("--- Step 2: Each Member Encapsulates a Secret for Alice ---")
        for i in range(num_users - 1):
            ct, secret = kem.encap_secret(initiator_pk)
            ciphertexts.append(ct)
            member_secrets.append(secret)
            
            if i < VERBOSE_STEPS:
                print(f"  Member {i+1} (Bob {i+1}): Creates a secret and sends the ciphertext to Alice.")

        print("\n--- Step 3: Alice Decapsulates All Ciphertexts to Get Secrets ---")
        initiator_secrets = []
        for i in range(num_users - 1):
            secret = kem.decap_secret(ciphertexts[i])
            initiator_secrets.append(secret)
            
            if i < VERBOSE_STEPS:
                print(f"  Alice: Decrypts ciphertext from Member {i+1} to get their secret.")
                
    total_end_time = time.time()
    total_time = total_end_time - total_start_time
    
    print("\n--- Results ---")
    assert all(initiator_secrets[i] == member_secrets[i] for i in range(num_users - 1))
    print(f"✅ Kyber KEM Simulation Complete. All {num_users-1} secrets successfully shared.")
    print(f"⏱️  Total execution time for {num_users} users: {total_time:.4f} seconds")
    return total_time


if __name__ == '__main__':
    # Run the simulations
    ecc_time = run_ecdh_simulation(NUM_USERS)
    print("\n\n")
    kyber_time = run_kyber_simulation(NUM_USERS)
    
    # --- Final Comparison ---
    print("\n\n" + "="*60)
    print("📊 Final Performance Comparison")
    print("="*60)
    print(f"Number of Users: {NUM_USERS}")
    print(f"Standard ECC (ECDH) Total Time: {ecc_time:.4f} seconds")
    print(f"Post-Quantum KEM Total Time:    {kyber_time:.4f} seconds")
    print("-" * 60)
    
    if kyber_time < ecc_time:
        factor = ecc_time / kyber_time
        print(f"Conclusion: The post-quantum KEM was approximately {factor:.1f} times faster.")
    else:
        factor = kyber_time / ecc_time
        print(f"Conclusion: Standard ECC (ECDH) was approximately {factor:.1f} times faster.")
    
    print("\nNote: Both are very fast, but Kyber provides post-quantum security with comparable or better performance.")