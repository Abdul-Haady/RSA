# RSA Project — Part B (C++17)

## Files

- `rsa.h` — required function declarations.
- `rsa.cpp` — implementations B0 through B8.
- `test_rsa.cpp` — assertions for the supplied test cases and edge cases.
- `demo.cpp` — interactive key-generation, text-encryption and decryption demo (B9).
- `break_key.cpp` — trial-division attack on the supplied toy RSA key (B10).

## Requirements

A C++17 compiler such as `g++`. No external libraries are used.

## Build and run the tests

```bash
g++ -std=c++17 -O2 rsa.cpp test_rsa.cpp -o test_rsa
./test_rsa
```

Expected output:

```text
All tests passed
```

## Build and run the interactive demo

```bash
g++ -std=c++17 -O2 rsa.cpp demo.cpp -o demo
./demo
```

Example input:

```text
43 59 13
Stop!
```

Expected output:

```text
Enter p q e: Public key: n = 2537, e = 13
Private key: d = 937
Block size: 2 letters
Message: Cleaned: STOP
Plaintext blocks: 1819 1415
Ciphertext: 2081 2182
Decrypted: STOP
```

## Build and run the toy-key attack

```bash
g++ -std=c++17 -O2 rsa.cpp break_key.cpp -o break_key
./break_key
```

Actual output from this implementation:

```text
p = 1000003
q = 1000033
Private key: d = 983264276609
Decrypted message: NUMBERTHEORYISFUNX
```

The program factors the supplied small modulus by trial division, computes the totient and private exponent, then decrypts the given ciphertext.

## Implementation notes

- `mul_mod` uses repeated doubling; it does not form the potentially overflowing product `a*b`.
- `mod_exp` uses repeated squaring and calls `mul_mod` for every multiplication.
- `extended_gcd` saves Euclidean quotients and performs the specified reverse substitution.
- `is_prime` uses trial division with `d <= n/d`, avoiding overflow from `d*d`.
- Text encoding follows A=00, ..., Z=25, pads incomplete blocks with X, and uses fixed-width ciphertext blocks.
- The toy-key attack is intentionally feasible only because the supplied modulus is small. This is textbook RSA for coursework, not secure production cryptography.
