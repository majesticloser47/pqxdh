# PQXDH Key Agreement Simulation

A C++17 proof of concept that explores the key-agreement calculations in Signal's [PQXDH specification](https://signal.org/docs/specifications/pqxdh/). The simulation runs Alice and Bob in a single process; it uses test keys and is intended for learning and experimentation, not secure messaging or production use.

## How it works

1. Bob generates an X25519 identity key, a signed X25519 prekey, a one-time X25519 prekey and an ML-KEM-1024 prekey. He signs the encoded signed prekeys with his identity key.
2. Alice verifies the prekey signatures, performs four X25519 operations, and encapsulates an ML-KEM shared secret. She combines the outputs with HKDF-SHA256 to derive a 32-byte key.
3. Bob uses Alice's public keys and KEM ciphertext with his private keys to calculate his own key. The simulation checks that the two keys match without printing them.

The program models a single exchange in memory. It does not implement identity trust, encrypted initial messages, one-time-key lifecycle management, or the complete PQXDH protocol.

**Note on the network experiment:** `talktome_server.cpp` and `talktome_client.cpp` are exploratory work towards showing offline initiation through a server. They are incomplete and are not part of the single-process simulation above. They are worth exploring too, and can be presented separately if required.

## Dependencies

These instructions target Ubuntu or Ubuntu on WSL. Install the compiler, build tools and development libraries:

```bash
sudo apt update
sudo apt install build-essential cmake ninja-build git libcrypto++-dev libsodium-dev libssl-dev
```

Build liboqs in your home directory. This uses the same version used during development:

```bash
cd ~
git clone --branch 0.16.0 --depth 1 https://github.com/open-quantum-safe/liboqs.git
cmake -S ~/liboqs -B ~/liboqs/build -G Ninja
cmake --build ~/liboqs/build
```

Build libxeddsa:

```bash
cd ~
git clone --branch v2.0.1 --depth 1 https://github.com/Syndace/libxeddsa.git
cmake -S ~/libxeddsa -B ~/libxeddsa/build
cmake --build ~/libxeddsa/build
ctest --test-dir ~/libxeddsa/build --output-on-failure
```

These commands build the libraries in `~/liboqs` and `~/libxeddsa`; they do not install them system-wide. If you already have compatible builds in those locations, you can use them instead.

## Build and run

Clone this repository, or navigate to your existing checkout:

```bash
git clone https://github.com/majesticloser47/pqxdh.git
cd pqxdh
```

Compile and run the simulation:

```bash
g++ -std=c++17 -Wall -Wextra \
  -include algorithm -include array \
  -include cryptopp/hkdf.h -include cryptopp/sha.h \
  test_xdh.cpp xdh.cpp kem.cpp signature.cpp \
  -I"$HOME/liboqs/build/include" \
  -I"$HOME/libxeddsa/include" \
  -I"$HOME/libxeddsa/ref10/include" \
  -L"$HOME/libxeddsa/bin/dynamic" \
  -Wl,-rpath,"$HOME/libxeddsa/bin/dynamic" \
  "$HOME/liboqs/build/lib/liboqs.a" \
  -lxeddsa -lcryptopp -lcrypto -lpthread \
  -o test_xdh

./test_xdh
```

The `-include` options supply headers used by the current `xdh.cpp`. The `-I`, `-L` and `rpath` options locate the local library builds; adjust these paths if your builds are elsewhere. A successful run ends with `Derived keys match.`

## Project structure

| Files | Purpose |
| --- | --- |
| `test_xdh.cpp` | Single-process Alice and Bob simulation. |
| `xdh.h`, `xdh.cpp` | X25519 key generation and agreement, plus HKDF-SHA256 using Crypto++. |
| `kem.h`, `kem.cpp` | ML-KEM-1024 key generation, encapsulation and decapsulation using liboqs. |
| `signature.h`, `signature.cpp` | Prekey signing and verification using libxeddsa. |

