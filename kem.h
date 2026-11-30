#ifndef KEM_H
#define KEM_H

#include <cryptopp/secblock.h>
using namespace CryptoPP;
using namespace std;

struct KEMKeyPair{
    SecByteBlock publicKey;
    SecByteBlock privateKey;
};

KEMKeyPair generateKEMKeyPair();

#endif