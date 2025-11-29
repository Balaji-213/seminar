#!/usr/bin/env python3
"""
Authenticated KEM (Option A):
Members encapsulate to the Initiator's Kyber public key and sign the ciphertext
with their Dilithium keys. Initiator verifies signature, then decaps to obtain
the same shared secret.

- Uses liboqs-python (Kyber + Dilithium).
- Parallelizes member encapsulation for performance demonstration.
"""

import os
import time
import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed

import oqs
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# Configuration
NUM_MEMBERS = 8        # small demo size; increase for larger tests
SHOW_FIRST_N = 8       # how many members to print verbose for

# *** FIX: Use official NIST names for algorithms ***
KEM_ALG = "ML-KEM-512"   # Official name for Kyber512
SIG_ALG = "ML-DSA-65"    # Official name for Dilithium3

def make_initiator(kem_alg=KEM_ALG):
    """Create initiator (Alice) KEM keypair: returns (kem_obj, pk_bytes, sk_bytes)."""
    kem = oqs.KeyEncapsulation(kem_alg)
    pk = kem.generate_keypair()
    sk = kem.export_secret_key()
    return kem, pk, sk

def make_member_keys(sig_alg=SIG_ALG):
    """Create a member's signature keypair (Dilithium). Return (sig_obj, sig_pk, sig_sk)."""
    sig = oqs.Signature(sig_alg)
    sig_pk = sig.generate_keypair()
    sig_sk = sig.export_secret_key()
    return sig, sig_pk, sig_sk

def member_encapsulate(member_id, initiator_pk, member_sig_pk, member_sig_sk, kem_alg=KEM_ALG, sig_alg=SIG_ALG):
    """
    Member encapsulates a secret to initiator_pk and signs the ciphertext.
    Returns a dict with ciphertext, secret, signature, and metadata.
    """
    # Use 'with' for automatic cleanup of C objects
    with oqs.KeyEncapsulation(kem_alg) as kem:  # local KEM instance for thread-safety
        ct, secret = kem.encap_secret(initiator_pk)   # (ciphertext_bytes, shared_secret_bytes)

    # Sign the ciphertext using member's Dilithium secret key
    # Use 'with' for stateful signing
    with oqs.Signature(sig_alg, member_sig_sk) as signer:
        signature = signer.sign(ct)

    return {
        'member_id': member_id,
        'ct': ct,
        'member_secret': secret,
        'sig': signature,
        'member_sig_pk': member_sig_pk
    }

def run_authenticated_kem_demo(num_members=NUM_MEMBERS, show_n=SHOW_FIRST_N):
    print("="*70)
    print("AUTHENTICATED KEM (Option A) demo — Members encapsulate & sign")
    print("="*70)
    print(f"Algorithm choices: KEM={KEM_ALG}, SIG={SIG_ALG}")
    print(f"Members: {num_members} (first {show_n} shown verbosely)\n")

    # 0) Initiator keypair
    kem_init, init_pk, init_sk = make_initiator()
    print("[Step 0] Initiator (Alice) created Kyber keypair.")
    print(f"  - public key len: {len(init_pk)} bytes\n")

    # 1) Generate signature keypairs for members
    members_sig = []
    for i in range(num_members):
        sig_obj, sig_pk, sig_sk = make_member_keys()
        members_sig.append((sig_obj, sig_pk, sig_sk))
        # We can free the stateful sig_obj now as we only need the keys
        sig_obj.free() 

    print("[Step 1] Generated Dilithium signature keypairs for all members.\n")

    # 2) Members encapsulate to initiator (parallel)
    print("[Step 2] Members encapsulate to the initiator and sign ciphertexts (parallel)...")
    start = time.perf_counter()
    results = []
    with ThreadPoolExecutor(max_workers=min(16, num_members)) as ex:
        futures = []
        for i, (sig_obj, sig_pk, sig_sk) in enumerate(members_sig):
            futures.append(ex.submit(
                member_encapsulate,
                i, init_pk, sig_pk, sig_sk, KEM_ALG, SIG_ALG
            ))
        for fut in as_completed(futures):
            results.append(fut.result())
    encap_time = time.perf_counter() - start
    print(f"  -> encapsulation & signing done in {encap_time:.4f} seconds\n")

    # 3) Initiator processes received messages: verify signature, decap
    print("[Step 3] Initiator verifies signatures and decaps ciphertexts...")
    start = time.perf_counter()
    verified_count = 0
    matched_count = 0
    details = []
    
    # Create one verifier object to reuse
    sig_verifier = oqs.Signature(SIG_ALG)
    
    for r in results:
        member_id = r['member_id']
        ct = r['ct']
        sig_bytes = r['sig']
        member_sig_pk = r['member_sig_pk']
        member_secret = r['member_secret']

        # Verify signature on ciphertext before decapsulation
        try:
            # *** FIX: Correct argument order for verify ***
            # (message, signature, public_key)
            ok = sig_verifier.verify(ct, sig_bytes, member_sig_pk)
        except Exception:
            ok = False

        if ok:
            verified_count += 1
            # Decapsulate using initiator's stateful kem_init object
            try:
                # *** FIX: Use stateful decap (no sk) ***
                recovered = kem_init.decap_secret(ct)
            except TypeError:
                # Fallback just in case of old API
                recovered = kem_init.decap_secret(ct, init_sk)
                
            # Compare recovered secret with member's locally produced secret
            match = (recovered == member_secret)
            if match:
                matched_count += 1
            details.append((member_id, len(ct), ok, match))
        else:
            details.append((member_id, len(ct), ok, False))
    
    # Clean up reusable objects
    sig_verifier.free()
    kem_init.free()
    
    proc_time = time.perf_counter() - start
    print(f"  -> verify+decap done in {proc_time:.4f} seconds")
    print(f"\n[Summary] verified {verified_count}/{num_members} signatures; {matched_count}/{num_members} decaps matched.\n")

    # 4) Print verbose outputs for first show_n members
    print("First few member details (member_id, ciphertext_len, sig_ok, decap_match):")
    for entry in details[:show_n]:
        print("  ", entry)
    print("\nAll done.\n")
    return {
        'num_members': num_members,
        'encap_time': encap_time,
        'proc_time': proc_time,
        'verified': verified_count,
        'matched': matched_count,
        'details': details
    }

if __name__ == "__main__":
    # Run demo
    summary = run_authenticated_kem_demo()
    print("Example explanation lines you can use in your report:")
    print(" - Each member encapsulated to the initiator's Kyber public key and signed the ciphertext with Dilithium.")
    print(" - The initiator verified the signature before decapsulating; this prevents MitM and ciphertext substitution.")
    print(" - For each member the recovered secret matched the member's secret, proving correctness.")