#include "rsa.h"
#include <iostream>
using namespace std;

int main() {
    const uint64 n = 1000036000099ULL;
    const uint64 e = 65537;
    const string ciphertext =
        "0614157364221 0502078796304 0031583460315";

    // Trial division: find the first divisor p, then q = n / p.
    uint64 p = 0;
    for (uint64 divisor = 2; divisor <= n / divisor; ++divisor) {
        if (n % divisor == 0) {
            p = divisor;
            break;
        }
    }

    if (p == 0) {
        cerr << "The supplied modulus is prime; no factor found.\n";
        return 1;
    }

    const uint64 q = n / p;
    const uint64 phi = (p - 1) * (q - 1);
    const uint64 d = mod_inverse(e, phi);
    const string message = decrypt_text(ciphertext, n, d);

    cout << "p = " << p << '\n';
    cout << "q = " << q << '\n';
    cout << "Private key: d = " << d << '\n';
    cout << "Decrypted message: " << message << '\n';
    return 0;
}