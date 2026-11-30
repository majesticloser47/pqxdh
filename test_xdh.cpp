#include "xdh.h"

using namespace std;

int main()
{
    //DH1
    X25519KeyPair aliceIdentityKeys = generateKeyPair();
    X25519KeyPair bobPreKeys = generateKeyPair();

    SecByteBlock aliceDH1 = computeSharedSecret(aliceIdentityKeys.privateKey, bobPreKeys.publicKey);
    SecByteBlock bobDH1 = computeSharedSecret(bobPreKeys.privateKey, aliceIdentityKeys.publicKey);

    // if(equal(aliceDH1.begin(), aliceDH1.end(), bobDH1.begin(), bobDH1.end())){
    //     cout << "DH1 match" << endl;
    // }
    // else{
    //     cout << "DH1 mismatch" << endl;
    // }

    //DH2
    X25519KeyPair aliceEphemeralKeys = generateKeyPair();
    X25519KeyPair bobIdentityKeys = generateKeyPair();

    SecByteBlock aliceDH2 = computeSharedSecret(aliceEphemeralKeys.privateKey, bobIdentityKeys.publicKey);
    SecByteBlock bobDH2 = computeSharedSecret(bobIdentityKeys.privateKey, aliceEphemeralKeys.publicKey);

    // if(equal(aliceDH2.begin(), aliceDH2.end(), bobDH2.begin(), bobDH2.end())){
    //     cout << "DH2 match" << endl;
    // }
    // else{
    //     cout << "DH2 mismatch" << endl;
    // }

    //DH3
    SecByteBlock aliceDH3 = computeSharedSecret(aliceEphemeralKeys.privateKey, bobPreKeys.publicKey);
    SecByteBlock bobDH3 = computeSharedSecret(bobPreKeys.privateKey, aliceEphemeralKeys.publicKey);

    // if(equal(aliceDH3.begin(), aliceDH3.end(), bobDH3.begin(), bobDH3.end())){
    //     cout << "DH3 match" << endl;
    // }
    // else{
    //     cout << "DH3 mismatch" << endl;
    // }

    //DH4 - it's optional, but lets do a one time pre key for bob, because YOLO!!
    X25519KeyPair bobOneTimePreKeys = generateKeyPair();
    SecByteBlock aliceDH4 = computeSharedSecret(aliceEphemeralKeys.privateKey, bobOneTimePreKeys.publicKey);
    SecByteBlock bobDH4 = computeSharedSecret(bobOneTimePreKeys.privateKey, aliceEphemeralKeys.publicKey);

    // if(equal(aliceDH4.begin(), aliceDH4.end(), bobDH4.begin(), bobDH4.end())){
    //     cout << "DH4 match" << endl;
    // }
    // else{
    //     cout << "DH4 mismatch" << endl;
    // }

    

    //keeping for later, need to derive final key from combined key
    // SecByteBlock aliceDerivedKey = deriveKey(aliceSharedSecret);
    // SecByteBlock bobDerivedKey = deriveKey(bobSharedSecret);
    
    // if(aliceDerivedKey.size() != bobDerivedKey.size()){
    //     cout << "size mismatch" << endl;
    //     return 1;
    // }

    // if(equal(aliceDerivedKey.begin(), aliceDerivedKey.end(), bobDerivedKey.begin(), bobDerivedKey.end())){
    //     cout << "match" << endl;
    // }
    // else{
    //     cout << "mismatch" << endl;
    // }

    return 0;
}