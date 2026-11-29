#include <cryptopp/xed25519.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

#include <iostream>
#include "xdh.h"

using namespace CryptoPP;


X25519KeyPair generateKeyPair()
{
    AutoSeededRandomPool random;
    x25519 xdh;

    X25519KeyPair keys{
        SecByteBlock(xdh.PrivateKeyLength()),
        SecByteBlock(xdh.PublicKeyLength())
    };

    xdh.GenerateKeyPair(random, keys.privateKey, keys.publicKey);

    return keys;
}
