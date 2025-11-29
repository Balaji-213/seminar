#!/usr/bin/env python3
"""
Block-design based + lattice-secure group key agreement demo.

- Build SBIBD blocks for a chosen k (v = k^2 + k + 1 participants).
- For each block, the block initiator (smallest index) generates a random block_key,
  encapsulates per-member using Kyber (KEM), and encrypts the block_key to each member
  (AES-GCM) under a symmetric key derived from the per-member KEM shared secret.
- The initiator signs each (ct || nonce || wrapped_block) with Dilithium so receivers can
  authenticate the source before decapsulation.
- Each member verifies signature, decaps, derives wrap key, and recovers block_key.
- A participant's final session key is HKDF(hash) over all block_keys for blocks that include them.

This script includes an OQS compatibility wrapper so it runs across different liboqs-python versions.
"""

import os
import time
import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed

# Crypto libs
import oqs
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# -------------- SBIBD construction (Algorithm 1 & 2 style) --------------
def construct_B(k):
    v = k*k + k + 1
    B = [ [None]*(k+1) for _ in range(v) ]
    # first k+1 blocks
    for i in range(0, k+1):
        for j in range(0, k+1):
            if j == 0:
                B[i][j] = 0
            else:
                B[i][j] = i*k + j
    # remaining blocks
    for i in range(k+1, v):
        for j in range(0, k+1):
            if j == 0:
                B[i][j] = (i-1)//k
            else:
                val = j*k + 1 + ((i - j + (j - 1) * ((i - 1)//k)) % k)
                B[i][j] = val
    return B

def reconstruct_E(B, k):
    v = len(B)
    E = [None]*v
    flag = [0]*v
    E[0] = B[0]
    for t in range(1, k+1):
        idx = t*k + 1
        E[t] = B[idx]
        flag[idx] = 1
    # place remaining
    for i in range(k+1, k*k + k + 1):
        if flag[i] == 1:
            continue
        Bi = B[i]
        placed = False
        for x in range(0, k+1):
            t_index = Bi[x]
            if E[t_index] is None:
                E[t_index] = Bi
                flag[i] = 1
                placed = True
                break
        if not placed:
            # fallback
            pass
    for idx in range(v):
        if E[idx] is None:
            E[idx] = B[idx]
    return E

# -------------- OQS compatibility wrapper --------------
class OQSKEMWrapper:
    """Uniform wrapper around various liboqs-python KEM APIs."""
    def __init__(self, alg_name):
        self.alg = alg_name
        # determine if modern API available
        if hasattr(oqs, "KeyEncapsulation"):
            self.mode = "modern"
            self.kem = oqs.KeyEncapsulation(self.alg)
        elif hasattr(oqs, "kem") and hasattr(oqs.kem, "KeyEncapsulation"):
            self.mode = "mid"
            self.kem = oqs.kem.KeyEncapsulation(self.alg)
        else:
            # legacy: functions like oqs.generate_keypair(alg), oqs.encap_secret(alg, pk)
            self.mode = "legacy"
            self.kem = None

    def generate_keypair(self):
        if self.mode in ("modern", "mid"):
            return self.kem.generate_keypair()
        else:
            return oqs.generate_keypair(self.alg)

    def export_secret_key(self):
        if self.mode in ("modern", "mid"):
            return self.kem.export_secret_key()
        else:
            # legacy may return sk separately; not every legacy binding exposes export; attempt common name
            try:
                return oqs.export_secret_key(self.alg)
            except Exception:
                return None

    def encap_secret(self, pk):
        if self.mode in ("modern", "mid"):
            # Use a new KEM object for encap to be thread-safe
            with oqs.KeyEncapsulation(self.alg) as kem_enc:
                return kem_enc.encap_secret(pk)
        else:
            return oqs.encap_secret(self.alg, pk)

    def decap_secret(self, ct, sk=None):
        if self.mode in ("modern", "mid"):
            # modern decap_secret often bound to object and uses internal sk state
            try:
                # Try stateful decap first (if kem object holds sk)
                return self.kem.decap_secret(ct)
            except TypeError:
                # Fallback: some versions accept sk explicitly
                with oqs.KeyEncapsulation(self.alg, sk) as kem_dec:
                    return kem_dec.decap_secret(ct)
        else:
            return oqs.decap_secret(self.alg, ct, sk)

    def free(self):
        if hasattr(self, "kem") and self.kem is not None:
            try:
                self.kem.free()
            except Exception:
                pass

class OQSSigWrapper:
    """Uniform wrapper around various liboqs-python Signature APIs."""
    def __init__(self, alg_name):
        self.alg = alg_name
        if hasattr(oqs, "Signature"):
            self.mode = "modern"
            self.sig = oqs.Signature(self.alg)
        elif hasattr(oqs, "sig") and hasattr(oqs.sig, "Signature"):
            self.mode = "mid"
            self.sig = oqs.sig.Signature(self.alg)
        else:
            self.mode = "legacy"
            self.sig = None

    def generate_keypair(self):
        if self.mode in ("modern", "mid"):
            return self.sig.generate_keypair()
        else:
            return oqs.generate_sig_keypair(self.alg)

    def export_secret_key(self):
        if self.mode in ("modern", "mid"):
            return self.sig.export_secret_key()
        else:
            try:
                return oqs.export_sig_secret_key(self.alg)
            except Exception:
                return None

    def sign(self, msg, sk=None):
        # many bindings support two forms: (msg, sk) or sign(msg) if object holds sk
        if self.mode in ("modern", "mid"):
            # Use the stateful API by instantiating with the sk
            # This is the most reliable method across versions
            with oqs.Signature(self.alg, sk) as signer:
                return signer.sign(msg)
        else:
            return oqs.sign(self.alg, msg, sk)

    def verify(self, msg, signature, pk):
        # Verification is stateless, so using the helper object is fine
        if self.mode in ("modern", "mid"):
            try:
                return self.sig.verify(msg, signature, pk)
            except TypeError:
                # some require pk first etc (rare)
                return oqs.verify(self.alg, msg, signature, pk)
        else:
            return oqs.verify(self.alg, msg, signature, pk)

    def free(self):
        if hasattr(self, "sig") and self.sig is not None:
            try:
                self.sig.free()
            except Exception:
                pass

# -------------- Helpers: KDF and symmetric wrap --------------
def derive_wrap_key(shared_secret, length=32):
    # shared_secret is bytes; use HKDF-SHA256
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=b"wrap")
    return hkdf.derive(shared_secret)

def aesgcm_encrypt(key, plaintext):
    aes = AESGCM(key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, plaintext, associated_data=None)
    return nonce, ct

def aesgcm_decrypt(key, nonce, ct):
    aes = AESGCM(key)
    return aes.decrypt(nonce, ct, associated_data=None)

# -------------- Main demo combining block-design schedule + lattice crypto --------------
def block_design_lattice_demo(k=3):
    """
    Run the full demo with SBIBD parameter k.
    v = k^2 + k + 1 participants.
    """
    print("\n=== Block-Design + Lattice-Secure Demo ===")
    print(f"SBIBD parameter k={k} -> v = k^2 + k + 1 participants")
    v = k*k + k + 1
    print(f"Participants (v) = {v}\n")

    # Build block design B and E
    B = construct_B(k)
    E = reconstruct_E(B, k)
    # E is a list of v blocks; each block is a list of k+1 participant indices

    # 1) Setup participants: create KEM and Signature keypairs for each participant
    # *** FIX: Use official NIST names ***
    KEM_NAME = "ML-KEM-512"  # Official name for Kyber512
    SIG_NAME = "ML-DSA-65"   # Official name for Dilithium3
    
    print("[Setup] Generating KEM (Kyber) and Signature (Dilithium) keypairs for all participants...")
    participants = []
    for i in range(v):
        kem_wrap = OQSKEMWrapper(KEM_NAME)
        pk = kem_wrap.generate_keypair()
        sk = kem_wrap.export_secret_key()
        # signature keys
        sig_wrap = OQSSigWrapper(SIG_NAME)
        sig_pk = sig_wrap.generate_keypair()
        sig_sk = sig_wrap.export_secret_key()
        participants.append({
            'idx': i,
            'kem_wrap': kem_wrap, # This is the stateful object holding the SK
            'kem_pk': pk,
            'kem_sk': sk, # Store sk for stateless/fallback operations
            'sig_wrap': sig_wrap, # This is just a helper
            'sig_pk': sig_pk,
            'sig_sk': sig_sk
        })
    print(" -> key generation done.\n")

    # 2) For each block in E, choose an initiator (use smallest index in block)
    print("[Running blocks] For each block, initiator creates block_key and wraps it to block members using KEM + AES-GCM.")
    block_keys = [None]*v
    t0 = time.perf_counter()
    for bi, block in enumerate(E):
        # block is list of participant indices (k+1 members)
        initiator_idx = min(block)
        initiator = participants[initiator_idx]
        members = [participants[j] for j in block]  # participant dicts
        # Random block key
        block_key = os.urandom(32)
        # Initiator wraps to each member (including itself: skip wrapping to self)
        wrapped_for = {}
        # create ephemeral KEM wrapper instance for initiator operations if needed
        kem_init = OQSKEMWrapper(KEM_NAME)
        sig_init = OQSSigWrapper(SIG_NAME)

        for mem in members:
            mem_idx = mem['idx']
            if mem_idx == initiator_idx:
                # initiator keeps block_key directly
                wrapped_for[mem_idx] = {
                    'ct': None,
                    'nonce': None,
                    'enc': None,
                    'sig': None
                }
                continue
            # encapsulate to member's public key
            ct, ss = kem_init.encap_secret(mem['kem_pk'])
            # derive wrap key
            wrap_key = derive_wrap_key(ss, 32)
            nonce, enc = aesgcm_encrypt(wrap_key, block_key)
            # sign the payload (ct || nonce || enc) with initiator's signature key
            payload = ct + nonce + enc
            signature = sig_init.sign(payload, initiator['sig_sk'])
            wrapped_for[mem_idx] = {
                'ct': ct,
                'nonce': nonce,
                'enc': enc,
                'sig': signature,
                'initiator_sig_pk': initiator['sig_pk']
            }
        block_keys[bi] = {
            'initiator': initiator_idx,
            'block': block,
            'block_key': block_key,
            'wrapped': wrapped_for
        }
        # free temporary wrappers
        kem_init.free(); sig_init.free()

    t1 = time.perf_counter()
    print(f" -> All blocks wrapped in {t1 - t0:.4f} seconds.\n")

    # 3) Members receive their wrapped materials for blocks they belong to, verify and recover block_key
    print("[Receive & verify] Each member verifies signature, decaps, and recovers block key for each block they are in.")
    # For reproducible demo, collect per-participant recovered block keys
    recovered_per_participant = {p['idx']: [] for p in participants}
    t2 = time.perf_counter()
    for bi, bkinfo in enumerate(block_keys):
        initiator_idx = bkinfo['initiator']
        block = bkinfo['block']
        for mem_idx in block:
            if mem_idx == initiator_idx:
                # initiator already knows block_key
                recovered_per_participant[mem_idx].append(bkinfo['block_key'])
                continue
            
            wrapped = bkinfo['wrapped'][mem_idx]
            ct = wrapped['ct']; nonce = wrapped['nonce']; enc = wrapped['enc']; sig = wrapped['sig']
            initiator_sig_pk = wrapped['initiator_sig_pk']
            
            # verify signature before decap
            verifier = OQSSigWrapper(SIG_NAME)
            ok = verifier.verify(ct + nonce + enc, sig, initiator_sig_pk)
            verifier.free()
            
            if not ok:
                print(f"Signature verification FAILED for block {bi}, member {mem_idx} (initiator {initiator_idx})")
                continue
                
            # decap to obtain shared secret (member side)
            # Use the member's own stateful KEM object
            mem_kem = participants[mem_idx]['kem_wrap']
            try:
                ss = mem_kem.decap_secret(ct) # Try stateful first
            except Exception:
                # Fallback to stateless
                ss = mem_kem.decap_secret(ct, participants[mem_idx]['kem_sk'])

            # derive wrap key and decrypt
            wrap_key = derive_wrap_key(ss, 32)
            try:
                recovered = aesgcm_decrypt(wrap_key, nonce, enc)
            except Exception as e:
                print(f"Decrypt failed for member {mem_idx} in block {bi}: {e}")
                continue
            recovered_per_participant[mem_idx].append(recovered)
    t3 = time.perf_counter()
    print(f" -> All members processed wrapped blocks in {t3 - t2:.4f} seconds.\n")

    # 4) For each participant, compute final session key as hash over concatenated block_keys they belong to (deterministic ordering)
    print("[Finalize] Derive final session key per participant by hashing block keys they received (canonical order).")
    participant_session_keys = {}
    for p in participants:
        idx = p['idx']
        # canonical: sort block_keys by block index and then concat
        keys = recovered_per_participant[idx]
        # sort by bytes to be deterministic (or by associated block indices if stored)
        keys_sorted = sorted(keys, key=lambda x: hashlib.sha256(x).digest())
        concat = b"".join(keys_sorted)
        session_key = hashlib.sha256(concat).digest()
        participant_session_keys[idx] = session_key

    # 5) Verify: are session keys equal for all participants? (paper's scheme often ensures global agreement)
    all_keys = list(participant_session_keys.values())
    same = all(k == all_keys[0] for k in all_keys)
    print("Verification: Do all participants derive the same session key?")
    print(" ->", "YES" if same else "NO")
    if not same:
        # Provide a small report showing first few participants' keys
        print("\nSample participant keys (hex, first 12 chars):")
        for i in range(min(8, len(all_keys))):
            print(f" P{i}: {participant_session_keys[i].hex()[:12]}")
    else:
        print(f"All participants derived identical session key: {all_keys[0].hex()[:32]}")

    # cleanup: free wrappers held by participants
    for p in participants:
        p['kem_wrap'].free(); p['sig_wrap'].free()

    return {
        'k': k, 'v': v,
        'E': E,
        'block_keys': block_keys,
        'participant_session_keys': participant_session_keys,
        'agreement': same
    }

# -------------- Run demo with k=3 (v=13) --------------
if __name__ == "__main__":
    # choose small k for demo speed
    result = block_design_lattice_demo(k=9)
    print("\n\n--- Example explanation lines for slides ---")
    print("1) We build a SBIBD (v = k^2 + k + 1) to schedule blocks E[i].")
    print("2) For each block, the smallest-index member acts as initiator and creates a random block key.")
    print("3) The initiator securely wraps the block key to each block member using Kyber (KEM) and AES-GCM.")
    print("4) The wrapped payload is signed with Dilithium so receivers authenticate before decapsulation.")
    print("5) Each participant collects block keys from blocks they belong to and hashes them together to produce their session key.")
    print("6) The printed verification indicates whether all participants arrived at the same final session key.")