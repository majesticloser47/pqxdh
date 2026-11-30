#ifndef XDH_H
#define XDH_H

#include <cryptopp/secblock.h>
#include <iostream>

using namespace CryptoPP;

struct X25519KeyPair
{
    SecByteBlock privateKey;
    SecByteBlock publicKey;
};

X25519KeyPair generateKeyPair();
SecByteBlock computeSharedSecret(SecByteBlock privateKey, SecByteBlock publicKey);
SecByteBlock deriveKey(SecByteBlock& sharedSecret);
#endif