#include "kem.h"
#include <oqs/oqs.h>
#include<memory>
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