#ifndef SIGNATURE_H
#define SIGNATURE_H

#include<cryptopp/secblock.h>
using namespace CryptoPP;

SecByteBlock signMessage(SecByteBlock& privateKey, SecByteBlock& message);

bool verifyMessage(SecByteBlock& publicKey, SecByteBlock& message, SecByteBlock& signature);

#endif