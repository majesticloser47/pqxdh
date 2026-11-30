#include "kem.h"
#include "xdh.h"
#include "signature.h"
#include <algorithm>
#include <iostream>
#include <oqs/oqs.h>
using namespace std;

int main()
{
    // creating bob's key pairs
    X25519KeyPair bobIdentityKeys = generateKeyPair();
    X25519KeyPair bobPreKeys = generateKeyPair();
    KEMKeyPair bobKEMKeys = generateKEMKeyPair();

    //encoding bob's prekey
    SecByteBlock encodedPreKey(1 + bobPreKeys.publicKey.size());
    encodedPreKey[0] = 0x05;
    copy(bobPreKeys.publicKey.begin(), bobPreKeys.publicKey.end(), encodedPreKey.begin() + 1);

    //encoding bob's KEM Pre key
    SecByteBlock encodedKEMPreKey(1 + bobKEMKeys.publicKey.size());
    encodedKEMPreKey[0] = 0x06;
    copy(bobKEMKeys.publicKey.begin(), bobKEMKeys.publicKey.end(), encodedKEMPreKey.begin() + 1);
    
    //signing both keys with identity private key
    SecByteBlock preKeySignature = signMessage(bobIdentityKeys.privateKey, encodedPreKey);
    SecByteBlock kemPreKeySignature = signMessage(bobIdentityKeys.privateKey, encodedKEMPreKey);
    
    //as a test, comment it out later...changing a bit to check if the sign verification fails
    // encodedPreKey[1] ^= 0x01;

    //letting alice verify the encoded keys (x25519 pre key and KEM pre key)
    if(!verifyMessage(bobIdentityKeys.publicKey, encodedPreKey, preKeySignature)){
        cout << "Encoded pre key could not be verified, signature is invalid" << endl;
        return 1;
    }

    if(!verifyMessage(bobIdentityKeys.publicKey, encodedKEMPreKey, kemPreKeySignature)){
        cout << "Encoded KEM pre key could not be verified, invalid signature" << endl;
    }

    cout << "Pre key signatures verified for X25519 prekey and KEM Pre key" << endl;

    //DH1
    X25519KeyPair aliceIdentityKeys = generateKeyPair();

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
    bobIterator = copy(bobKEMSecret.begin(), bobKEMSecret.end(), bobIterator);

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
        return 1;
    }

    return 0;
}