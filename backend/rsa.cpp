#include "rsa.h"
using namespace std;

#include <algorithm>
#include <cctype>
#include <limits>
#include <vector>

uint64 mul_mod(uint64 a, uint64 b, uint64 m) {
    if (m == 0) {
        throw invalid_argument("modulus must be positive");
    }

    a %= m;
    b %= m;
    uint64 result = 0;

    // Repeated doubling. The project guarantees m < 2^63, so when
    // a and result are below m, a+a and result+a fit in uint64.
    while (b > 0) {
        if (b % 2 == 1) {
            result = (result + a) % m;
        }
        a = (a + a) % m;
        b /= 2;
    }
    return result;
}

uint64 mod_exp(uint64 b, uint64 n, uint64 m) {
    if (m == 0) {
        throw invalid_argument("modulus must be positive");
    }

    uint64 x = 1 % m;
    uint64 power = b % m;

    while (n > 0) {
        if (n % 2 == 1) {
            x = mul_mod(x, power, m);
        }
        power = mul_mod(power, power, m);
        n /= 2;
    }
    return x;
}

uint64 gcd(uint64 a, uint64 b) {
    while (b != 0) {
        uint64 r = a % b;
        a = b;
        b = r;
    }
    return a;
}

long long extended_gcd(long long a, long long b, long long &s, long long &t) {
    if (a < 0 || b < 0) {
        throw invalid_argument("extended_gcd expects nonnegative inputs");
    }

    const long long original_a = a;
    const long long original_b = b;
    vector<long long> quotients;

    long long r0 = a;
    long long r1 = b;
    while (r1 != 0) {
        quotients.push_back(r0 / r1);
        long long remainder = r0 % r1;
        r0 = r1;
        r1 = remainder;
    }

    // Reverse the saved Euclidean divisions, following the project handout.
    long long x = 1;
    long long y = 0;
    for (int i = static_cast<int>(quotients.size()); i > 0; --i) {
        const long long q = quotients[i - 1];
        const long long next_x = y;
        const long long next_y = x - q * y;
        x = next_x;
        y = next_y;
    }

    s = x;
    t = y;
    (void)original_a;
    (void)original_b;
    return r0;
}

uint64 mod_inverse(uint64 a, uint64 m) {
    if (m == 0 || m > static_cast<uint64>(numeric_limits<long long>::max())) {
        throw invalid_argument("invalid modulus");
    }

    // Reducing a first preserves the gcd and guarantees it fits in long long.
    long long s = 0;
    long long t = 0;
    const uint64 reduced_a = a % m;
    long long g = extended_gcd(static_cast<long long>(reduced_a),
                               static_cast<long long>(m), s, t);
    if (g != 1) {
        throw invalid_argument("no inverse");
    }

    long long r = s % static_cast<long long>(m);
    if (r < 0) {
        r += static_cast<long long>(m);
    }
    return static_cast<uint64>(r);
}

bool is_prime(uint64 n) {
    if (n < 2) {
        return false;
    }
    for (uint64 d = 2; d <= n / 2; ++d) {
        if (n % d == 0) {
            return false;
        }
    }
    return true;
}

void generate_keys(uint64 p, uint64 q, uint64 e, uint64 &n, uint64 &d) {
    if (!is_prime(p) || !is_prime(q)) {
        throw invalid_argument("p and q must be prime");
    }
    if (p == q) {
        throw invalid_argument("p and q must be distinct");
    }

    // The project guarantees p,q < 2^31, so this product fits in uint64.
    const uint64 phi = (p - 1) * (q - 1);
    if (e <= 1 || e >= phi || gcd(e, phi) != 1) {
        throw invalid_argument("invalid public exponent");
    }

    const uint64 new_n = p * q;
    const uint64 new_d = mod_inverse(e, phi);
    n = new_n;
    d = new_d;
}

uint64 encrypt(uint64 M, uint64 n, uint64 e) {
    if (n == 0 || M >= n) {
        throw invalid_argument("message block must be less than n");
    }
    return mod_exp(M, e, n);
}

uint64 decrypt(uint64 C, uint64 n, uint64 d) {
    if (n == 0 || C >= n) {
        throw invalid_argument("ciphertext block must be less than n");
    }
    return mod_exp(C, d, n);
}

int block_size(uint64 n) {
    uint64 z = 0;
    int k = 0;

    // A k-letter block is at most the value 2525...25 (k pairs).
    while (k < 9) {
        z = z * 100 + 25;
        if (z >= n) {
            break;
        }
        ++k;
    }

    if (k == 0) {
        throw invalid_argument("n is too small for text encoding");
    }
    return k;
}

static string clean_text(const string &text) {
    string cleaned;
    for (unsigned char c : text) {
        if (isalpha(c)) {
            cleaned.push_back(static_cast<char>(toupper(c)));
        }
    }
    return cleaned;
}

static string zero_pad(uint64 value, int width) {
    string result = to_string(value);
    if (static_cast<int>(result.size()) < width) {
        result.insert(0, width - static_cast<int>(result.size()), '0');
    }
    return result;
}

string encrypt_text(const string &text, uint64 n, uint64 e) {
    const int k = block_size(n);
    string cleaned = clean_text(text);
    if (cleaned.empty()) {
        return "";
    }

    while (static_cast<int>(cleaned.size()) % k != 0) {
        cleaned.push_back('X');
    }

    const int width = static_cast<int>(to_string(n).size());
    string output;

    for (int start = 0; start < static_cast<int>(cleaned.size()); start += k) {
        uint64 M = 0;
        for (int j = 0; j < k; ++j) {
            const char c = cleaned[start + j];
            M = M * 100 + static_cast<uint64>(c - 'A');
        }

        const uint64 C = encrypt(M, n, e);
        if (!output.empty()) {
            output.push_back(' ');
        }
        output += zero_pad(C, width);
    }
    return output;
}

string decrypt_text(const string &blocks, uint64 n, uint64 d) {
    const int k = block_size(n);
    string output;
    if (blocks.empty()) {
        return output;
    }

    uint64 num = 0;
    bool reading_digits = false;
    const uint64 max_value = numeric_limits<uint64>::max();

    auto process_block = [&]() {
        const uint64 M_decrypted = decrypt(num, n, d);
        uint64 value = M_decrypted;
        string letters(k, 'A');

        for (int pos = k - 1; pos >= 0; --pos) {
            const uint64 code = value % 100;
            value /= 100;
            if (code > 25) {
                throw invalid_argument("decrypted block has invalid letter code");
            }
            letters[pos] = static_cast<char>('A' + code);
        }
        if (value != 0) {
            throw invalid_argument("decrypted block is too large");
        }
        output += letters;
    };

    for (int i = 0; i <= static_cast<int>(blocks.size()); ++i) {
        const bool at_end = (i == static_cast<int>(blocks.size()));
        const char c = at_end ? ' ' : blocks[i];

        if (c >= '0' && c <= '9') {
            const uint64 digit = static_cast<uint64>(c - '0');
            if (num > (max_value - digit) / 10) {
                throw invalid_argument("ciphertext number is too large");
            }
            num = num * 10 + digit;
            reading_digits = true;
        } else if (c == ' ') {
            if (!reading_digits) {
                throw invalid_argument("malformed ciphertext blocks");
            }
            process_block();
            num = 0;
            reading_digits = false;
        } else {
            throw invalid_argument("ciphertext must contain digits separated by spaces");
        }
    }
    return output;
}