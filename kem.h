#ifndef KEM_H
#define KEM_H

#include <cryptopp/secblock.h>
using namespace CryptoPP;
using namespace std;

struct KEMKeyPair{
    SecByteBlock publicKey;
    SecByteBlock privateKey;
};

struct KEMEncapsulation{
    SecByteBlock ciphertext;
    SecByteBlock sharedSecret;
};

KEMKeyPair generateKEMKeyPair();
KEMEncapsulation encapsulate(SecByteBlock& publicKey); //bob ka public key
SecByteBlock decapsulate(SecByteBlock& ciphertext, SecByteBlock& privateKey); //alice ka ciphertext, bob ka private key
#endif