# RSA Studio

An interactive RSA cryptography learning environment built with C++, JavaScript, HTML, and CSS.

RSA Studio combines a C++ cryptographic engine with a local web interface to demonstrate how RSA encryption works, from key generation to encryption, decryption, and basic cryptographic attacks.

## Features

- **Key Forge:** Generate RSA public and private key pairs.
- **Encryption Lab:** Encrypt messages using RSA.
- **Decryption Lab:** Decrypt ciphertext using private keys.
- **Algorithm Simulator:** Visualize the mathematical steps behind RSA.
- **Attack Lab:** Explore RSA vulnerabilities and basic key-breaking techniques.
- **RSA Playground:** Experiment with RSA parameters and operations.

## Tech Stack

- **Backend:** C++ (RSA implementation)
- **Server:** Node.js
- **Frontend:** HTML, CSS, JavaScript
- **Compiler:** MinGW-w64 (G++)

## Project Structure

```text
RSA/
├── backend/
│   ├── rsa.cpp
│   ├── rsa.h
│   ├── rsa_cli.cpp
│   └── break_key.cpp
├── frontend/
│   ├── index.html
│   ├── styles.css
│   └── js/
│       └── app.js
├── server.js
├── README.md
└── .gitignore
```

## Getting Started

### Prerequisites

- Node.js and npm
- MinGW-w64 (G++ compiler)
- VS Code (recommended)

### Installation

1. Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/RSA-Studio.git
cd RSA-Studio
```

2. Compile the C++ RSA engine:

```bash
g++ -std=c++17 -O2 backend/rsa.cpp backend/rsa_cli.cpp -o backend/rsa_cli.exe
```

3. Start the local server:

```bash
node server.js
```

4. Open your browser and visit:

```text
http://127.0.0.1:3000
```

## Disclaimer

RSA Studio is an educational project intended to demonstrate RSA cryptography and its underlying mathematical principles. It is not intended for production-grade encryption or handling sensitive information.
