#include "kem.h"
#include<iostream>

using namespace std;
int main(){
    KEMKeyPair bobKeys = generateKEMKeyPair();
    // cout << "Generated key pair for bob with public key size " << bobKeys.publicKey.size() << " and private key size " << bobKeys.privateKey.size() << endl;

    KEMEncapsulation aliceResult = encapsulate(bobKeys.publicKey);
    // cout << "Alice encapsulated with ciphertext length " << aliceResult.ciphertext.size() << " and shared secret length " << aliceResult.sharedSecret.size() << endl;
    SecByteBlock bobSharedSecret = decapsulate(aliceResult.ciphertext, bobKeys.privateKey);

    if(aliceResult.sharedSecret == bobSharedSecret){
        cout << "Shared secrets match!" << endl;
    }
    else{
        cout << "Shared secrets don't match!" << endl;
    }
    return 0;
}