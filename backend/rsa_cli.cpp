#include "rsa.h"

#include <iostream>
#include <stdexcept>
#include <string>
#include <limits>

using namespace std;

static uint64 parse_uint64(const char *text, const char *name) {
    if (text == nullptr || *text == '\0' || *text == '-') {
        throw invalid_argument(string("Invalid ") + name + ".");
    }

    size_t used = 0;
    unsigned long long value = stoull(text, &used);
    if (text[used] != '\0') {
        throw invalid_argument(string("Invalid ") + name + ".");
    }
    return static_cast<uint64>(value);
}

static void require_argc(int argc, int expected, const char *usage) {
    if (argc != expected) {
        throw invalid_argument(string("Usage: ") + usage);
    }
}

int main(int argc, char *argv[]) {
    try {
        if (argc < 2) {
            throw invalid_argument(
                "Commands: keygen, encrypt-text, decrypt-text, encrypt, decrypt, trace");
        }

        const string command = argv[1];

        if (command == "keygen") {
            require_argc(argc, 5, "rsa_cli keygen p q e");

            const uint64 p = parse_uint64(argv[2], "p");
            const uint64 q = parse_uint64(argv[3], "q");
            const uint64 e = parse_uint64(argv[4], "e");

            uint64 n = 0, d = 0;
            generate_keys(p, q, e, n, d);
            const uint64 phi = (p - 1) * (q - 1);
            const int k = block_size(n);

            // server.js reads these fields in this exact order.
            cout << n << '|' << phi << '|' << d << '|' << k;
        }
        else if (command == "encrypt-text") {
            require_argc(argc, 5, "rsa_cli encrypt-text n e text");
            const uint64 n = parse_uint64(argv[2], "n");
            const uint64 e = parse_uint64(argv[3], "e");
            cout << encrypt_text(argv[4], n, e);
        }
        else if (command == "decrypt-text") {
            require_argc(argc, 5, "rsa_cli decrypt-text n d blocks");
            const uint64 n = parse_uint64(argv[2], "n");
            const uint64 d = parse_uint64(argv[3], "d");
            cout << decrypt_text(argv[4], n, d);
        }
        else if (command == "encrypt") {
            require_argc(argc, 5, "rsa_cli encrypt n e message");
            const uint64 n = parse_uint64(argv[2], "n");
            const uint64 e = parse_uint64(argv[3], "e");
            const uint64 message = parse_uint64(argv[4], "message");
            cout << encrypt(message, n, e);
        }
        else if (command == "decrypt") {
            require_argc(argc, 5, "rsa_cli decrypt n d ciphertext");
            const uint64 n = parse_uint64(argv[2], "n");
            const uint64 d = parse_uint64(argv[3], "d");
            const uint64 ciphertext = parse_uint64(argv[4], "ciphertext");
            cout << decrypt(ciphertext, n, d);
        }
        else if (command == "trace") {
            require_argc(argc, 5, "rsa_cli trace base exponent modulus");

            const uint64 base = parse_uint64(argv[2], "base");
            const uint64 exponent = parse_uint64(argv[3], "exponent");
            const uint64 modulus = parse_uint64(argv[4], "modulus");

            if (modulus == 0) {
                throw invalid_argument("Modulus must be greater than zero.");
            }

            // Each displayed value is calculated by the project's own mod_exp().
            // The adapter does not implement a second exponentiation algorithm.
            if (exponent == 0) {
                cout << "0|0|1|" << (1 % modulus);
            } else {
                uint64 prefix = 0;
                bool first = true;

                for (unsigned i = 0; i < 64 && (exponent >> i) != 0; ++i) {
                    const uint64 bit = (exponent >> i) & 1ULL;
                    if (bit != 0) {
                        prefix |= (1ULL << i);
                    }

                    const uint64 power = mod_exp(base, (1ULL << i), modulus);
                    const uint64 accumulator = mod_exp(base, prefix, modulus);

                    if (!first) cout << '\n';
                    first = false;
                    cout << i << '|' << bit << '|' << power << '|' << accumulator;
                }
            }
        }
        else {
            throw invalid_argument("Unknown command.");
        }
    }
    catch (const exception &ex) {
        cerr << ex.what();
        return 1;
    }

    return 0;
}
