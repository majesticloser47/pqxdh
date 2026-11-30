#include "signature.h"
#include <cryptopp/osrng.h>
#include <xeddsa.h>
#include <stdexcept>
#include<limits>
#include<stdexcept>

using namespace CryptoPP;
using namespace std;

SecByteBlock signMessage(SecByteBlock& privateKey, SecByteBlock& message){
    if(xeddsa_init() < 0){
        throw runtime_error("Couldnt init libexddsa");
    }
    SecByteBlock signingPrivateKey(32);
    SecByteBlock nonce(64);
    SecByteBlock signature(64);
    AutoSeededRandomPool random;
    random.GenerateBlock(nonce.data(), nonce.size());
    priv_force_sign(signingPrivateKey.data(), privateKey.data(), false); //false means the sign bit is 0

    ed25519_priv_sign(signature.data(), signingPrivateKey, message.data(), (uint32_t)(message.size()), nonce.data());

    return signature;
} 

bool verifyMessage(SecByteBlock& publicKey, SecByteBlock& message, SecByteBlock& signature){
    
    //reject if the dignal vector has a sign of 1
    if((signature[63] & 0x80) != 0){
        return false;
    }

    if(xeddsa_init() < 0){
        throw runtime_error("Couldnt init libexddsa");
    }

    SecByteBlock verifyPublicKey(32);

    curve25519_pub_to_ed25519_pub(verifyPublicKey.data(), publicKey.data(), false);

    int result = ed25519_verify(signature.data(), verifyPublicKey.data(), message.data(), (uint32_t)(message.size()));

    return result == 0;
}