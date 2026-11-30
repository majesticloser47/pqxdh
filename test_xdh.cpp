#include "kem.h"
#include "xdh.h"
#include <oqs/oqs.h>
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

    //and now we encapsulate...enter post quantum magic
    KEMKeyPair bobKEMKeys = generateKEMKeyPair();
    KEMEncapsulation aliceKEMResult = encapsulate(bobKEMKeys.publicKey);

    SecByteBlock bobKEMSecret = decapsulate(aliceKEMResult.ciphertext, bobKEMKeys.privateKey);

    if(aliceKEMResult.sharedSecret == bobKEMSecret){
        cout << "KEM secrets match!!" << endl;
    }
    else{
        cout << "KEM secrets don't match." << endl;
    }

    //key material to pass to DeriveKey function
    SecByteBlock aliceKeyMaterial(aliceDH1.size() + aliceDH2.size() + aliceDH3.size() + aliceDH4.size() + aliceKEMResult.sharedSecret.size());
    auto aliceIterator = aliceKeyMaterial.begin();
    aliceIterator = copy(aliceDH1.begin(), aliceDH1.end(), aliceIterator);
    aliceIterator = copy(aliceDH2.begin(), aliceDH2.end(), aliceIterator);
    aliceIterator = copy(aliceDH3.begin(), aliceDH3.end(), aliceIterator);
    aliceIterator = copy(aliceDH4.begin(), aliceDH4.end(), aliceIterator);
    aliceIterator = copy(aliceKEMResult.sharedSecret.begin(), aliceKEMResult.sharedSecret.end(), aliceIterator);

    SecByteBlock bobKeyMaterial(bobDH1.size() + bobDH2.size() + bobDH3.size() + bobDH4.size() + bobKEMSecret.size());
    auto bobIterator = bobKeyMaterial.begin();
    bobIterator = copy(bobDH1.begin(), bobDH1.end(), bobIterator);
    bobIterator = copy(bobDH2.begin(), bobDH2.end(), bobIterator);
    bobIterator = copy(bobDH3.begin(), bobDH3.end(), bobIterator);
    bobIterator = copy(bobDH4.begin(), bobDH4.end(), bobIterator);
    bobIterator = copy(aliceKEMResult.sharedSecret.begin(), aliceKEMResult.sharedSecret.end(), bobIterator);

    // cout << "Alice key material length = " << aliceKeyMaterial.size() << endl;
    // cout << "Bob key material length = " << bobKeyMaterial.size() << endl;

    //derive the final keys
    SecByteBlock aliceDerivedKey = deriveKey(aliceKeyMaterial);
    SecByteBlock bobDerivedKey = deriveKey(bobKeyMaterial);

    if(aliceDerivedKey.size() != bobDerivedKey.size()){
        cout << "size mismatch" << endl;
        return 1;
    }
    else{
        cout << "Alice derived key length = " << aliceDerivedKey.size() << endl;
        cout << "Bob derived key length = " << bobDerivedKey.size() << endl;
    }

    if(equal(aliceDerivedKey.begin(), aliceDerivedKey.end(), bobDerivedKey.begin(), bobDerivedKey.end())){
        cout << "derivekey match" << endl;
    }
    else{
        cout << "derivekey mismatch" << endl;
    }

    return 0;
}