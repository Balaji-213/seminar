# Post-Quantum Group Key Agreement Benchmarks

This repository contains code to benchmark and demonstrate post-quantum–secure group key agreement schemes and compare them against classical ECC/ECDH baselines. It includes:

Micro and group benchmarks for ECC vs Kyber KEM.

A star-topology authenticated KEM protocol.

An SBIBD (block-design) + lattice-secure group key agreement.

A Latin-Square-based lattice group key agreement (LBLS-KA).

Plotting utilities to turn log files into CSVs and runtime plots.

A shell script to build and install liboqs and liboqs-python.

All post-quantum primitives are implemented using the Open Quantum Safe (oqs) Python bindings, with standardized algorithms such as ML-KEM and ML-DSA.

# Repository Structure
## Core benchmarks

benchmark_one_kem_new_dev.py
Micro-benchmark that compares a standard 2-party ECC key agreement (ECDH on SECP384R1) implemented with the cryptography library against a Kyber768 KEM using oqs. It reports average runtime per iteration and highlights the performance gap between classical ECC and lattice KEM. 

benchmark_final_maincode_balaji

benchmark_final_maincode_balaji.py
Simulates a group setting with NUM_USERS (default 800) where:

Simulation 1 runs ECC-based group key establishment using ECDH between an initiator and all members.

Simulation 2 runs Kyber KEM-based group key establishment, encapsulating to a single initiator public key.
Prints total execution times for both schemes and a final performance comparison. 

benchmark_one_kem_new_dev

## Protocol demos

Check_1.py – Star Authenticated KEM Demo
Implements an authenticated KEM in a star topology (“Option A”):

The initiator (Alice) holds a Kyber KEM keypair (ML-KEM-512).

Each member has a Dilithium signature keypair (ML-DSA-65).

Members encapsulate a secret to Alice’s Kyber public key and sign the ciphertext with their Dilithium key.

Alice verifies each signature and decapsulates to retrieve the same shared secret.
Uses ThreadPoolExecutor to parallelize member encapsulation and reports verification and decapsulation statistics. 

Check_1

Check_2.py – SBIBD + Lattice-Secure Group Key Agreement
Demonstrates a block-design based group key agreement:

Constructs SBIBD blocks for given k (participants v = k^2 + k + 1).

For each block, the smallest index acts as initiator and creates a random block_key.

Initiator encapsulates to each member using a Kyber KEM (via a compatibility wrapper for different liboqs APIs), derives a symmetric key via HKDF, and encrypts the block key using AES-GCM.

The wrapped payload is signed with Dilithium (ML-DSA) so receivers authenticate the initiator before decapsulation.

Members verify, decapsulate, decrypt, and finally each participant hashes all their block keys to derive a session key; the script verifies whether all participants get the same key. 

Check_2

latin_test_final_balaji.py – LBLS-KA: Latin-Based Lattice Square Key Agreement
Implements the LBLS-KA protocol inspired by Latin squares for cloud data sharing, using standardized post-quantum algorithms:

KEM: ML-KEM-768 (Kyber768)

Signatures: ML-DSA-87 (Dilithium5)

Uses a User class with Kyber and Dilithium keys, short-term secrets, and per-round message state M[k].

Constructs a cyclic Latin square of size 2^t and applies Latin-square-based permutations to user secrets.

Runs the protocol over t = ⌈log₂(n)⌉ rounds using Kyber to encrypt/XOR part-keys and Dilithium to authenticate messages.

Optionally inserts virtual “cloud” users to reach a power-of-two structure size.

Verifies that all real users derive the same session key and prints a security/complexity summary.
It also contains benchmarking helpers (ECC vs PQ operations) and logs lines like Testing with N users and Protocol completed in X.XXXX seconds, which are used by the plotting scripts.

## Plotting utilities

These scripts parse plain-text logs and produce CSVs and runtime plots.

plot_latin.py

Parses files matching latin_logs*.txt in a log directory.

Extracts pairs of Testing with N users and Protocol completed in X.XXXX seconds.

Aggregates multiple trials per group size, saves latin_results.csv, and generates latin_runtime.png (runtime vs group size with error bars). 

plot_latin

plot_sbibd.py

Parses files matching logs_sbibd_k*.txt.

For each file, extracts k from filename, computes v = k^2 + k + 1, and sums all X.XXXX seconds occurrences as total time.

Saves sbibd_results.csv and sbibd_runtime.png (runtime vs v). 

plot_sbibd

plot_star.py

Parses files matching logs_star_*.txt.

Extracts group size from filename and sums all done in X.XXXX seconds phase times as total runtime.

Aggregates (mean/std) per group size, writes star_results.csv, and generates star_runtime.png. 

plot_star

## Environment setup

install_2.sh
Bash script to set up a working environment for liboqs and liboqs-python:

Creates and activates a virtual environment at ~/oqs-env_2.

Installs system dependencies via apt (cmake, ninja, OpenSSL dev, Python dev, build tools, git).

Clones liboqs from GitHub, builds it with CMake+Ninja, and installs it into $HOME/liboqs-install.

Exports LD_LIBRARY_PATH and LIBOQS_INSTALL_PATH.

Installs the Python wrapper liboqs-python from GitHub with pip.

Runs a small Python snippet to test that oqs imports correctly and prints available KEM algorithms.

## Prerequisites

OS: Linux (scripts assume apt and standard build tools).

Python: 3.x with venv module.

System packages: Installed automatically by install_2.sh (cmake, ninja-build, libssl-dev, python3-dev, git, build-essential).

## Environment Setup

From the repo root:

## Make the script executable
chmod +x install_2.sh

## Run the setup script
./install_2.sh


This will:

Create and activate ~/oqs-env_2 (Python virtualenv).

Build and install liboqs into ~/liboqs-install.

Install the oqs Python bindings.

Verify that import oqs works.

Note: After opening a new shell, you may need to re-activate the venv:

source ~/oqs-env_2/bin/activate

# How to Run the Scripts

All commands below assume you have activated the virtual environment (e.g., source ~/oqs-env_2/bin/activate) and are in the project directory.

## Micro ECC vs Kyber Benchmark
python benchmark_one_kem_new_dev.py


Runs multiple iterations of:

standard_ecc_core_cryptography() – ECDH (SECP384R1) + HKDF.

lattice_modified_protocol_core_oqs() – Kyber768 KEM. 

benchmark_final_maincode_balaji

Prints average runtime (in ms) for each and a note about relative performance and PQ security.

## Group ECC vs Kyber Benchmark
python benchmark_final_maincode_balaji.py


Uses NUM_USERS (default: 800) to simulate:

ECC group key establishment via ECDH between an initiator and each member.

Post-quantum group key establishment via Kyber KEM with a single initiator public key. 

benchmark_one_kem_new_dev

At the end, prints a summary comparing total execution times.

You can edit NUM_USERS at the top of the file to explore other group sizes.

## Star Authenticated KEM Demo (Option A)
python Check_1.py


Uses the settings:

NUM_MEMBERS – number of members (default: small demo size).

KEM_ALG = "ML-KEM-512", SIG_ALG = "ML-DSA-65". 

Check_1

The demo:

Generates a Kyber keypair for the initiator.

Generates Dilithium keypairs for each member.

Members encapsulate secrets to the initiator and sign ciphertexts.

Initiator verifies signatures, decapsulates, and checks that recovered secrets match.

Output includes:

Encapsulation and signing time.

Verification + decapsulation time.

Count of verified signatures and matching secrets.

A sample of (member_id, ciphertext_len, sig_ok, decap_match) tuples.

## SBIBD + Lattice-Secure Demo
python Check_2.py


Core function: block_design_lattice_demo(k=...).

k controls:

Number of participants: v = k^2 + k + 1.

SBIBD block structure. 

Check_2

For each block:

Initiator generates a random block key.

Uses Kyber (ML-KEM-512 via wrapper) to derive per-member symmetric keys.

Wraps block keys with AES-GCM, signs payloads with Dilithium (ML-DSA-65).

The script:

Reconstructs per-participant session keys by hashing their block keys.

Verifies whether all participants share the same session key.

Prints timing for block processing and a final “YES/NO” agreement result.

You can change k in the if __name__ == "__main__": block to experiment with different SBIBD sizes.

## Latin-Based Lattice Square Key Agreement (LBLS-KA)
python latin_test_final_balaji.py


Uses the LBLS-KA protocol with:

Users User-0, User-1, ... each having Kyber and Dilithium keys.

Latin square–based mixing of short-term secrets.

t = ⌈log₂(n)⌉ key-agreement rounds. 

latin_test_final_balaji

The main script:

Iterates over a predefined list of group sizes (e.g., 8, 16, 32, 64, 128, 256, 512).

For each size, instantiates users, runs the protocol, and prints whether all users agreed on a session key and how long it took.

Logs lines suitable for parsing by plot_latin.py (e.g., Testing with N users, Protocol completed in X.XXXX seconds). 

plot_latin

You can adjust test_sizes in __main__ to match the group sizes you want to benchmark.

# Generating Plots from Logs

All plotting scripts follow a common pattern:

Collect log files from a directory (default: current directory).

Parse them into a pandas DataFrame.

Save a CSV with aggregated stats.

Produce a PNG plot.

Make sure you have matplotlib and pandas installed (they should be installed into your venv when needed).

## Latin LBLS-KA Runtime vs Group Size
python plot_latin.py --logs path/to/latin/logs \
                     --out_csv latin_results.csv \
                     --out_png latin_runtime.png


Expects latin_logs*.txt in --logs.

Output:

latin_results.csv – mean and std total time per group size.

latin_runtime.png – error-bar plot of runtime vs group size. 

plot_latin

## SBIBD-Based KA Runtime vs Group Size
python plot_sbibd.py --logs path/to/sbibd/logs \
                     --out_csv sbibd_results.csv \
                     --out_png sbibd_runtime.png


Expects logs_sbibd_k*.txt in --logs.

Output:

sbibd_results.csv – per-k/v total runtime.

sbibd_runtime.png – runtime vs v. 

plot_sbibd

## Star Authenticated KEM Runtime vs Group Size
python plot_star.py --logs path/to/star/logs \
                    --out_csv star_results.csv \
                    --out_png star_runtime.png


Expects logs_star_*.txt in --logs.

Output:

star_results.csv – mean/std total runtime per group size.

star_runtime.png – runtime vs group size with error bars. 

plot_star

# Suggested Reproducibility Workflow

## Set up environment

chmod +x install_2.sh
./install_2.sh
source ~/oqs-env_2/bin/activate


## Run protocol benchmarks to generate logs

Run latin_test_final_balaji.py and redirect output to something like latin_logs_trial_1.txt.

Run Check_2.py with various k and save logs logs_sbibd_k3.txt, logs_sbibd_k5.txt, etc.

Run Check_1.py for different group sizes and save logs logs_star_8.txt, logs_star_16.txt, etc.

## Generate CSVs and plots

Use plot_latin.py, plot_sbibd.py, plot_star.py on the corresponding log folders.

## Use micro/group benchmarks

Run benchmark_one_kem_new_dev.py and benchmark_final_maincode_balaji.py to get headline numbers comparing ECC vs post-quantum KEMs.

# Troubleshooting

ModuleNotFoundError: No module named 'oqs'
Make sure:

The virtual environment ~/oqs-env_2 is activated.

install_2.sh ran successfully and built liboqs + liboqs-python.

Linking errors related to liboqs

Ensure LD_LIBRARY_PATH includes $HOME/liboqs-install/lib.

If running in a fresh shell, re-source your venv and, if needed, export LD_LIBRARY_PATH again.

Matplotlib backend issues

If running on a headless server, comment out plt.show() lines in the plotting scripts and just use the saved PNGs.
