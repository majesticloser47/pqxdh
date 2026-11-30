#include "kem.h"
#include<iostream>

using namespace std;
int main(){
    KEMKeyPair bobKeys = generateKEMKeyPair();
    cout << "Generated key pair for bob with public key size " << bobKeys.publicKey.size() << " and private key size " << bobKeys.privateKey.size() << endl;
    return 0;
}