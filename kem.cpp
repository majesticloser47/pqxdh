#include "kem.h"
#include <oqs/oqs.h>
#include<memory>
#include<stdexcept>
using namespace std;

KEMKeyPair generateKEMKeyPair(){
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);

    KEMKeyPair keys{
        SecByteBlock(kem->length_public_key),
        SecByteBlock(kem->length_secret_key)
    };
    OQS_STATUS result = OQS_KEM_keypair(kem, keys.publicKey.data(), keys.privateKey.data());
    OQS_KEM_free(kem);
    if(result == OQS_SUCCESS){
        return keys;
    }
    return KEMKeyPair{SecByteBlock(0), SecByteBlock(0)};
}

KEMEncapsulation encapsulate(SecByteBlock& publicKey){
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);
    
    if(publicKey.size() != kem->length_public_key){
        throw std::runtime_error("ML-KEM-1024 init failed, sorry.");
    }
    
    KEMEncapsulation encpasulationOutput{
        SecByteBlock(kem->length_ciphertext),
        SecByteBlock(kem->length_shared_secret)
    };

    OQS_STATUS res = OQS_KEM_encaps(kem, encpasulationOutput.ciphertext.data(), encpasulationOutput.sharedSecret.data(), publicKey.data());
    OQS_KEM_free(kem);

    if(res == OQS_SUCCESS){
        return encpasulationOutput;
    }
    return KEMEncapsulation{SecByteBlock(0), SecByteBlock(0)};
}

SecByteBlock decapsulate(SecByteBlock& aliceCiphertext, SecByteBlock& bobPrivateKey){
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);
    if(aliceCiphertext.size() != kem->length_ciphertext || bobPrivateKey.size() != kem->length_secret_key){
        throw std::runtime_error("ML-KEM-1024 init failed, sorry.");
    }
    SecByteBlock sharedSecret(kem->length_shared_secret);
    OQS_STATUS result = OQS_KEM_decaps(kem, sharedSecret.data(), aliceCiphertext.data(), bobPrivateKey.data());
    OQS_KEM_free(kem);

    if(result == OQS_SUCCESS){
        return sharedSecret;
    }
    return SecByteBlock(0);

}