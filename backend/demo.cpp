#include "rsa.h"
using namespace std;

#include <cctype>
#include <iostream>
#include <limits>
#include <string>

static string clean_for_display(const string &text) {
    string cleaned;
    for (unsigned char c : text) {
        if (isalpha(c)) {
            cleaned.push_back(static_cast<char>(toupper(c)));
        }
    }
    return cleaned;
}

static string plaintext_blocks(const string &cleaned, int k) {
    if (cleaned.empty()) return "(none)";
    string padded = cleaned;
    while (static_cast<int>(padded.size()) % k != 0) padded.push_back('X');

    string result;
    for (int i = 0; i < static_cast<int>(padded.size()); i += k) {
        uint64 value = 0;
        for (int j = 0; j < k; ++j) {
            value = value * 100 + static_cast<uint64>(padded[i + j] - 'A');
        }
        if (!result.empty()) result += ' ';
        result += to_string(value);
    }
    return result;
}

int main() {
    uint64 p = 0, q = 0, e = 0, n = 0, d = 0;

    while (true) {
        cout << "Enter p q e: ";
        if (!(cin >> p >> q >> e)) {
            cerr << "Invalid input.\n";
            return 1;
        }
        try {
            generate_keys(p, q, e, n, d);
            break;
        } catch (const invalid_argument &ex) {
            cout << ex.what() << "\nPlease try again.\n";
        }
    }

    const int k = block_size(n);
    cout << "Public key: n = " << n << ", e = " << e << '\n';
    cout << "Private key: d = " << d << '\n';
    cout << "Block size: " << k << " letters\n";

    cin.ignore(numeric_limits<streamsize>::max(), '\n');
    cout << "Message: ";
    string message;
    getline(cin, message);

    const string cleaned = clean_for_display(message);
    const string cipher = encrypt_text(message, n, e);
    cout << "Cleaned: " << cleaned << '\n';
    cout << "Plaintext blocks: " << plaintext_blocks(cleaned, k) << '\n';
    cout << "Ciphertext: " << cipher << '\n';
    cout << "Decrypted: " << decrypt_text(cipher, n, d) << '\n';
    return 0;
}