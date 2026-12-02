#include "rsa.h"
using namespace std;

#include <cassert>
#include <iostream>
#include <stdexcept>

int main() {
    // B0: modular multiplication, including edge cases and large operands.
    assert(mul_mod(7, 8, 5) == 1);
    assert(mul_mod(0, 99, 7) == 0);
    assert(mul_mod(0, 0, 1) == 0);
    assert(mul_mod(7, 8, 1) == 0);
    assert(mul_mod(7, 8, 5) == mul_mod(2, 3, 5)); // operands >= modulus
    assert(mul_mod(123456789012ULL, 987654321098ULL, 1000036000099ULL) ==
           813538246183ULL);
    const uint64 near_limit = (1ULL << 63) - 25;
    assert(mul_mod(near_limit - 1, near_limit - 2, near_limit) == 2);

    // B1: fast modular exponentiation.
    assert(mod_exp(3, 644, 645) == 36);
    assert(mod_exp(1819, 13, 2537) == 2081);
    assert(mod_exp(5, 0, 7) == 1);
    assert(mod_exp(0, 0, 7) == 1);
    assert(mod_exp(2, 1000000000ULL, 1000000007ULL) == 140625001ULL);
    assert(mod_exp(123, 0, 1) == 0);
    assert(mod_exp(0, 100, 7) == 0);

    // B2: Euclidean algorithm.
    assert(gcd(252, 198) == 18);
    assert(gcd(13, 2436) == 1);
    assert(gcd(17, 0) == 17);
    assert(gcd(0, 0) == 0);
    assert(gcd(0, 17) == 17);

    // B3: extended Euclidean algorithm and Bézout coefficients.
    long long s = 0, t = 0;
    long long g = extended_gcd(252, 198, s, t);
    assert(g == 18 && s == 4 && t == -5);
    assert(g == s * 252 + t * 198);
    g = extended_gcd(4620, 101, s, t);
    assert(g == 1 && s == -35 && t == 1601);
    assert(g == s * 4620 + t * 101);

    // B4: modular inverses, including the no-inverse exception.
    assert(mod_inverse(3, 7) == 5);
    assert(mod_inverse(101, 4620) == 1601);
    assert(mod_inverse(13, 2436) == 937);
    assert(mod_inverse(43, 600) == 307);
    assert(mod_inverse(0, 1) == 0);
    bool threw = false;
    try { (void)mod_inverse(2, 6); }
    catch (const invalid_argument &) { threw = true; }
    assert(threw);

    // B5: trial-division primality test.
    assert(is_prime(2) && is_prime(2539) && is_prime(1000003));
    assert(!is_prime(0) && !is_prime(1) && !is_prime(2537) && !is_prime(561));

    // B6: RSA key generation and invalid key inputs.
    uint64 n = 0, d = 0;
    generate_keys(43, 59, 13, n, d);
    assert(n == 2537 && d == 937);
    threw = false;
    try { generate_keys(42, 59, 13, n, d); }
    catch (const invalid_argument &) { threw = true; }
    assert(threw);
    threw = false;
    try { generate_keys(43, 43, 13, n, d); }
    catch (const invalid_argument &) { threw = true; }
    assert(threw);
    threw = false;
    try { generate_keys(43, 59, 2, n, d); }
    catch (const invalid_argument &) { threw = true; }
    assert(threw);

    // B7: integer-block encryption and decryption.
    assert(encrypt(1819, 2537, 13) == 2081);
    assert(encrypt(1415, 2537, 13) == 2182);
    assert(decrypt(981, 2537, 937) == 704);
    assert(decrypt(461, 2537, 937) == 1115);
    threw = false;
    try { (void)encrypt(2537, 2537, 13); }
    catch (const invalid_argument &) { threw = true; }
    assert(threw);
    threw = false;
    try { (void)decrypt(2537, 2537, 937); }
    catch (const invalid_argument &) { threw = true; }
    assert(threw);

    // B8: text encoding, padding, fixed-width blocks, and decoding.
    assert(block_size(2537) == 2);
    assert(encrypt_text("STOP", 2537, 13) == "2081 2182");
    assert(encrypt_text("Stop!", 2537, 13) == "2081 2182");
    assert(encrypt_text("abc", 2537, 13) == "0001 0027");
    assert(decrypt_text("0981 0461", 2537, 937) == "HELP");
    assert(decrypt_text(encrypt_text("DISCRETE", 2537, 13), 2537, 937) == "DISCRETE");
    assert(encrypt_text("123 !!!", 2537, 13).empty());
    assert(decrypt_text("", 2537, 937).empty());

    cout << "All tests passed\n";
    return 0;
}