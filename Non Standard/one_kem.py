import oqs
import time
import os
import binascii
from py_ecc.bn128 import G1, G2, pairing, multiply, add, FQ12

# --- Simulation Parameters ---
NUM_USERS = 10
VERBOSE_STEPS = 3 # How many step-by-step examples to print

def run_bilinear_simulation(num_users):
    """
    Simulates a contributory key agreement using bilinear pairings.
    
    Workflow: Each user generates a secret value. A final key is formed
    by combining all these secret values using the pairing's properties.
    This simulates the core computational load of the protocol from your paper.
    """
    print("="*60)
    print("🔑 Simulation 1: Bilinear Pairing-Based Group Key Agreement")
    print("="*60)
    print(f"Simulating for {num_users} users. Showing details for the first {VERBOSE_STEPS}...\n")

    start_time = time.time()
    
    # In a real protocol, these would be distributed system parameters
    master_secret = int.from_bytes(os.urandom(32), 'big')
    S = multiply(G1, master_secret) # A master public value
    
    user_contributions = []
    
    print("--- Step 1: Each User Generates and Broadcasts a Contribution ---")
    for i in range(num_users):
        # Each user 'i' generates a random secret r_i
        r_i = int.from_bytes(os.urandom(32), 'big')
        
        # Each user computes their contribution M_i = ê(S, r_i*G1)
        # This involves one scalar multiplication and one pairing per user.
        r_i_G1 = multiply(G1, r_i)
        M_i = pairing(G2, add(S, r_i_G1)) # Example contribution formula
        user_contributions.append(M_i)
        
        if i < VERBOSE_STEPS:
            print(f"  User {i+1}: Generates secret r_{i+1}, computes and shares M_{i+1}")

    print("\n--- Step 2: Aggregating Contributions to Form the Group Key ---")
    # The final key is the product of all individual contributions
    # This is a fast operation in the target group FQ12.
    group_key = FQ12.one()
    for M_i in user_contributions:
        group_key *= M_i
        
    print("  All contributions multiplied together to form the final shared key.")
    
    end_time = time.time()
    total_time = end_time - start_time
    
    print("\n--- Results ---")
    print(f"✅ Bilinear Pairing Simulation Complete.")
    # print(f"Final Group Key (Hex): {group_key.coeffs[0].n:x}")
    print(f"⏱️  Total execution time for {num_users} users: {total_time:.4f} seconds")
    return total_time


def run_kyber_simulation(num_users):
    """
    Simulates key agreement for a group using a KEM.

    Workflow: One user (the "initiator" or "server") generates a key pair.
    Every other user encapsulates a secret against the initiator's public key.
    This is a common client-server or star-topology model for group setup.
    """
    print("="*60)
    print("⚛️  Simulation 2: Kyber KEM-Based Key Agreement")
    print("="*60)
    print(f"Simulating for {num_users} users (1 initiator, {num_users-1} members).")
    print(f"Showing details for the first {VERBOSE_STEPS} members...\n")

    kem_name = "Kyber768"
    total_start_time = time.time()
    
    with oqs.KeyEncapsulation(kem_name) as kem:
        
        # --- Step 1: Initiator (Alice) Generates Key Pair ---
        print("--- Step 1: Initiator (Alice) Generates her Key Pair ---")
        initiator_pk = kem.generate_keypair()
        initiator_sk = kem.export_secret_key()
        print("  Alice publishes her public key for the group.\n")

        ciphertexts = []
        member_secrets = []

        # --- Step 2: Each Member (Bobs) Encapsulates a Secret ---
        print("--- Step 2: Each Member Encapsulates a Secret for Alice ---")
        for i in range(num_users - 1):
            # Each member 'i' uses Alice's public key to generate a key and ciphertext
            ct, secret = kem.encap_secret(initiator_pk)
            ciphertexts.append(ct)
            member_secrets.append(secret) # For verification only
            
            if i < VERBOSE_STEPS:
                print(f"  Member {i+1} (Bob {i+1}): Creates a secret and sends the ciphertext to Alice.")

        # --- Step 3: Initiator (Alice) Decapsulates All Ciphertexts ---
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
    # Verification that the process worked for all members
    assert all(initiator_secrets[i] == member_secrets[i] for i in range(num_users - 1))
    print(f"✅ Kyber KEM Simulation Complete. All {num_users-1} secrets successfully shared.")
    print(f"⏱️  Total execution time for {num_users} users: {total_time:.4f} seconds")
    return total_time


if __name__ == '__main__':
    # Run the simulations
    pairing_time = run_bilinear_simulation(NUM_USERS)
    print("\n\n")
    kyber_time = run_kyber_simulation(NUM_USERS)
    
    # --- Final Comparison ---
    print("\n\n" + "="*60)
    print("📊 Final Performance Comparison")
    print("="*60)
    print(f"Number of Users: {NUM_USERS}")
    print(f"Bilinear Pairing Total Time: {pairing_time:.4f} seconds")
    print(f"Kyber KEM Total Time:       {kyber_time:.4f} seconds")
    print("-" * 60)
    
    if kyber_time < pairing_time:
        factor = pairing_time / kyber_time
        print(f"Conclusion: Kyber was approximately {factor:.1f} times faster.")
    else:
        factor = kyber_time / pairing_time
        print(f"Conclusion: Bilinear Pairings were approximately {factor:.1f} times faster.")
    
    print("\nNote: Bilinear pairings are computationally expensive. Lattice-based KEMs like Kyber are designed for high performance and are significantly faster, in addition to being quantum-resistant.")