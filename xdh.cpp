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

SecByteBlock deriveKey(CryptoPP::SecByteBlock& sharedSecret){
    SecByteBlock derivedKey(32);\

    //extra prefix fo zeroes for shared secret
    SecByteBlock modifiedSharedSecret(32+sharedSecret.size());
    fill_n(modifiedSharedSecret.data(), 32, 0xFF);
    copy_n(sharedSecret.data(), sharedSecret.size(), modifiedSharedSecret.data()+32);
    
    CryptoPP::HKDF<CryptoPP::SHA256> hkdf;
    std::string label = "PQXDHLocalSim_CURVE25519_SHA-256_ML-KEM-1024";
    std::array<CryptoPP::byte, CryptoPP::SHA256::DIGESTSIZE> salt{};
    hkdf.DeriveKey(derivedKey, derivedKey.size(), modifiedSharedSecret, modifiedSharedSecret.size(), salt.data(), salt.size(), (CryptoPP::byte*)label.data(), label.size());
    return derivedKey;
}