#include "xdh.h"
#include "kem.h"
#include "signature.h"

#include <cryptopp/secblock.h>

#include <algorithm>
#include <exception>
#include <iostream>

using namespace std;
using namespace CryptoPP;

// Bob's public data. usually, this is sent to the server and stored so that Alice can connect even if Bob is offline, 
// that is covered in the network based simulation.
struct PublicBundle
{
    SecByteBlock identityPublicKey;
    SecByteBlock encodedSignedPrekey;
    SecByteBlock oneTimePrekeyPublicKey;
    SecByteBlock encodedKEMPrekey;

    SecByteBlock signedPrekeySignature;
    SecByteBlock kemPrekeySignature;
};


// Alice's initial public data
struct InitialData
{
    SecByteBlock aliceIdentityPublicKey;
    SecByteBlock aliceEphemeralPublicKey;
    SecByteBlock kemCiphertext;
};


// add the type byte used by our PoC before a public key.
SecByteBlock encodePublicKey(unsigned char type, SecByteBlock& publicKey)
{
    SecByteBlock encoded(1 + publicKey.size());
    encoded[0] = type;

    copy(publicKey.begin(), publicKey.end(), encoded.begin() + 1);

    return encoded;
}


// combining the DH results and the KEM shared secret to get the key material
SecByteBlock combineKeyMaterial(SecByteBlock& dh1, SecByteBlock& dh2, SecByteBlock& dh3, SecByteBlock& dh4, SecByteBlock& kemSecret)
{
    SecByteBlock combined(dh1.size() + dh2.size() + dh3.size() + dh4.size() +kemSecret.size());

    auto output = combined.begin();

    output = copy(dh1.begin(), dh1.end(), output);
    output = copy(dh2.begin(), dh2.end(), output);
    output = copy(dh3.begin(), dh3.end(), output);
    output = copy(dh4.begin(), dh4.end(), output);
    copy(kemSecret.begin(), kemSecret.end(), output);

    return combined;
}


int main()
{
    try
    {
        cout << "Bob publishes his prekeys" << endl;

        X25519KeyPair bobIdentity = generateKeyPair();
        X25519KeyPair bobSignedPrekey = generateKeyPair();
        X25519KeyPair bobOneTimePrekey = generateKeyPair();
        KEMKeyPair bobKEMPrekey = generateKEMKeyPair();

        SecByteBlock encodedSignedPrekey = encodePublicKey(
            0x05,
            bobSignedPrekey.publicKey
        );

        SecByteBlock encodedKEMPrekey = encodePublicKey(
            0x06,
            bobKEMPrekey.publicKey
        );

        // bob signs both encoded public prekeys with his identity key
        SecByteBlock signedPrekeySignature = signMessage(
            bobIdentity.privateKey,
            encodedSignedPrekey
        );

        SecByteBlock kemPrekeySignature = signMessage(
            bobIdentity.privateKey,
            encodedKEMPrekey
        );

        // bob's key bundle sent to alice
        PublicBundle bundle{
            bobIdentity.publicKey,
            encodedSignedPrekey,
            bobOneTimePrekey.publicKey,
            encodedKEMPrekey,
            signedPrekeySignature,
            kemPrekeySignature
        };

        cout << "Bob prepared his public prekey bundle.\n";
        cout << "--------------------------------------------------------" << endl;

        cout << "\nAlice initiates verification and key agreement";

        if (bundle.encodedSignedPrekey.size() != 33 || bundle.encodedSignedPrekey[0] != 0x05)
        {
            cerr << "Invalid encoded X25519 prekey." << endl;
            return 1;
        }

        if (bundle.encodedKEMPrekey.size() != 1569 || bundle.encodedKEMPrekey[0] != 0x06)
        {
            cerr << "Invalid encoded ML-KEM-1024 prekey." << endl;
            return 1;
        }

        if (!verifyMessage(bundle.identityPublicKey, bundle.encodedSignedPrekey, bundle.signedPrekeySignature))
        {
            cerr << "X25519 prekey signature is invalid." << endl;
            return 1;
        }

        if (!verifyMessage(bundle.identityPublicKey, bundle.encodedKEMPrekey, bundle.kemPrekeySignature))
        {
            cerr << "KEM prekey signature is invalid." << endl;
            return 1;
        }

        cout << "Alice verified both prekey signatures." << endl;

        // Negative checks: changing either signed prekey must cause
        // its original signature to fail verification.
        // SecByteBlock changedCurvePrekey = bundle.encodedSignedPrekey;
        // changedCurvePrekey[1] ^= 0x01;
        // if (verifyMessage(
        //         bundle.identityPublicKey,
        //         changedCurvePrekey,
        //         bundle.signedPrekeySignature))
        // {
        //     cerr << "Changed X25519 prekey was incorrectly accepted.\n";
        //     return 1;
        // }

        // SecByteBlock changedKEMPrekey = bundle.encodedKEMPrekey;
        // changedKEMPrekey[1] ^= 0x01;

        // if (verifyMessage(bundle.identityPublicKey, changedKEMPrekey, bundle.kemPrekeySignature))
        // {
        //     cerr << "Changed KEM prekey was incorrectly accepted." << endl;
        //     return 1;
        // }
        // cout << "Changed prekeys were rejected." << endl;

        SecByteBlock bobSignedPrekeyPublic(bundle.encodedSignedPrekey.data() + 1, bundle.encodedSignedPrekey.size() - 1); //because oif the extra type bit
        SecByteBlock bobKEMPrekeyPublic(bundle.encodedKEMPrekey.data() + 1, bundle.encodedKEMPrekey.size() - 1); //because oif the extra type bit

        X25519KeyPair aliceIdentity = generateKeyPair();
        X25519KeyPair aliceEphemeral = generateKeyPair();

        SecByteBlock aliceDH1 = computeSharedSecret(aliceIdentity.privateKey,bobSignedPrekeyPublic);

        SecByteBlock aliceDH2 = computeSharedSecret(aliceEphemeral.privateKey, bundle.identityPublicKey);
        SecByteBlock aliceDH3 = computeSharedSecret(aliceEphemeral.privateKey, bobSignedPrekeyPublic);
        SecByteBlock aliceDH4 = computeSharedSecret(aliceEphemeral.privateKey, bundle.oneTimePrekeyPublicKey);

        KEMEncapsulation aliceKEM = encapsulate(bobKEMPrekeyPublic);

        SecByteBlock aliceKeyMaterial = combineKeyMaterial(aliceDH1, aliceDH2, aliceDH3, aliceDH4, aliceKEM.sharedSecret);
        SecByteBlock aliceDerivedKey = deriveKey(aliceKeyMaterial);

        InitialData initialData{
            aliceIdentity.publicKey,
            aliceEphemeral.publicKey,
            aliceKEM.ciphertext
        };

        cout << "Alice derived her key and prepared initial data.\n";
        cout << "--------------------------------------------------------" << endl;

        cout << "\nNow Bob completes the agreement" << endl;

        SecByteBlock bobDH1 = computeSharedSecret(bobSignedPrekey.privateKey, initialData.aliceIdentityPublicKey);
        SecByteBlock bobDH2 = computeSharedSecret(bobIdentity.privateKey, initialData.aliceEphemeralPublicKey);
        SecByteBlock bobDH3 = computeSharedSecret(bobSignedPrekey.privateKey, initialData.aliceEphemeralPublicKey);
        SecByteBlock bobDH4 = computeSharedSecret(bobOneTimePrekey.privateKey, initialData.aliceEphemeralPublicKey);

        SecByteBlock bobKEMSecret = decapsulate(initialData.kemCiphertext, bobKEMPrekey.privateKey);

        SecByteBlock bobKeyMaterial = combineKeyMaterial(bobDH1, bobDH2, bobDH3, bobDH4, bobKEMSecret);
        SecByteBlock bobDerivedKey = deriveKey(bobKeyMaterial);

        // not printing any keys here
        if (aliceDerivedKey != bobDerivedKey)
        {
            cerr << "Derived keys do not match.\n";
            return 1;
        }

        cout << "Bob derived his key.\n";
        cout << "Alice's key length: " << aliceDerivedKey.size() << " bytes\n";
        cout << "Bob's key length: " << bobDerivedKey.size() << " bytes\n";
        cout << "Derived keys match.\n";

        return 0;
    }
    catch (const exception& error)
    {
        cerr << "Simulation failed: " << error.what() << '\n';
        return 1;
    }
}