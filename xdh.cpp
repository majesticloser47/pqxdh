#include <cryptopp/xed25519.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

#include <iostream>
#include "xdh.h"

using namespace CryptoPP;
using namespace std;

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

SecByteBlock computeSharedSecret(SecByteBlock privateKey, SecByteBlock bobsPublicKey){
    x25519 xdh;
    if (privateKey.size() != xdh.PrivateKeyLength() || bobsPublicKey.size() != xdh.PublicKeyLength()){
        throw invalid_argument("Invalid key length");
    }

    SecByteBlock sharedSecret(xdh.AgreedValueLength());
    bool success = xdh.Agree(sharedSecret, privateKey, bobsPublicKey);
    if(!success){
        throw runtime_error("Agreement didn't work...sorryyyy");
    }
    bool allZero = true;
    for(unsigned int i=0; i < sharedSecret.size(); i++){
        if (sharedSecret[i] != 0){
            allZero = false;
            break;
        }
    }

    if(allZero){
        throw runtime_error("Shared secret is all zeros");
    }

    return sharedSecret;
}