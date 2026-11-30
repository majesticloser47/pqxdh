#include <oqs/oqs.h>
#include <cryptopp/secblock.h>
#include<iostream>
using namespace std;
using namespace CryptoPP;
int main(){
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);
    if(kem == nullptr){
        cerr << "ML-KEM-1024 initialization failed, sorry." << endl;
        return 1;
    }

    //making bob's keypair
    SecByteBlock bobPublicKey(kem->length_public_key);
    SecByteBlock bobPrivateKey(kem->length_secret_key);

    OQS_STATUS res = OQS_KEM_keypair(kem, bobPublicKey.data(), bobPrivateKey.data());

    if(res == OQS_SUCCESS){
        // cout << "Generated KEM key pair" << endl;
        // cout << "Key lengths = " << bobPublicKey.size() << ", " << bobPrivateKey.size() << endl;
        
        //making alice's shared secret and ciphertext
        SecByteBlock ciphertext(kem->length_ciphertext);
        SecByteBlock aliceSharedSecret(kem->length_shared_secret);
        
        OQS_STATUS result = OQS_KEM_encaps(kem, ciphertext, aliceSharedSecret.data(), bobPublicKey.data());

        if(result == OQS_SUCCESS){
            cout << "Alice encapsulated the shared secret of size " << aliceSharedSecret.size() << " with ciphertext of size " << ciphertext.size() << endl;
        }

        //make bob's shared secret
        SecByteBlock bobSharedSecret(kem->length_shared_secret);

        result = OQS_KEM_decaps(kem, bobSharedSecret.data(), ciphertext.data(), bobPrivateKey.data());

        if(result == OQS_SUCCESS){
            cout << "Bob decapsulated the shared secret of size " << bobSharedSecret.size() << endl;
        }
        
        if(std::equal(aliceSharedSecret.begin(), aliceSharedSecret.end(), bobSharedSecret.begin(), bobSharedSecret.end())){
            cout << "Shared secrets match!" << endl;
        }
        else{
            cout << "Shared secrets do not match!" << endl;
        }
        OQS_KEM_free(kem);
    }
    return 0;
}