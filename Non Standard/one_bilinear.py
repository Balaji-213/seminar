import os
from py_ecc.bn128 import G1, G2, pairing, multiply, FQ12

def demonstrate_bilinear_pairing():
    """
    Demonstrates and verifies the core bilinear property of pairings.
    e(a*P, b*Q) = e(P, Q)^(a*b)
    """
    print("Demonstrating Bilinear Pairing Property 🧐")
    print("-" * 40)

    # 1. Generate two random private keys (scalars)
    # These are our 'a' and 'b' values.
    # In a real application, these would be kept secret.
    private_key_a = int.from_bytes(os.urandom(32), 'big')
    private_key_b = int.from_bytes(os.urandom(32), 'big')

    print(f"Scalar 'a': {private_key_a}")
    print(f"Scalar 'b': {private_key_b}")
    print("-" * 40)

    # 2. Calculate the corresponding points on the curves G1 and G2.
    # This is equivalent to scalar multiplication: a * G1 and b * G2
    # G1 and G2 are the predefined generator points for their respective groups.
    point_a_g1 = multiply(G1, private_key_a)
    point_b_g2 = multiply(G2, private_key_b)

    # print("Point a*G1:", point_a_g1)
    # print("Point b*G2:", point_b_g2)
    # print("-" * 40)

    # 3. Now, let's verify the bilinear property.
    
    # Calculate the left-hand side of the equation: e(a*G1, b*G2)
    lhs = pairing(point_b_g2, point_a_g1)

    # Calculate the right-hand side of the equation: e(G1, G2)^(a*b)
    # First, compute the pairing of the generator points
    pairing_of_generators = pairing(G2, G1)
    
    # Then, raise the result to the power of (a * b)
    # This exponentiation happens in the target group FQ12.
    rhs = pairing_of_generators ** (private_key_a * private_key_b)

    print("✅ Verification:")
    print(f"LHS e(a*G1, b*G2) calculated.")
    print(f"RHS e(G1, G2)^(a*b) calculated.")
    # print("\nLHS Result:", lhs)
    # print("RHS Result:", rhs)
    print("-" * 40)

    # 4. Check if the results are equal
    if lhs == rhs and lhs != FQ12.one():
        print("✅ Success! The bilinear property holds.")
        print("LHS and RHS are equal.")
    else:
        print("❌ Failure! The bilinear property does not hold.")

if __name__ == '__main__':
    demonstrate_bilinear_pairing()