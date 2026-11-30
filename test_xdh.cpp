#include "xdh.h"

using namespace std;

int main()
{
    X25519KeyPair aliceKeys = generateKeyPair();
    X25519KeyPair bobKeys = generateKeyPair();

    SecByteBlock aliceSharedSecret = computeSharedSecret(aliceKeys.privateKey, bobKeys.publicKey);
    SecByteBlock bobSharedSecret = computeSharedSecret(bobKeys.privateKey, aliceKeys.publicKey);

    SecByteBlock aliceDerivedKey = deriveKey(aliceSharedSecret);
    SecByteBlock bobDerivedKey = deriveKey(bobSharedSecret);

    if(aliceDerivedKey.size() != bobDerivedKey.size()){
        cout << "size mismatch" << endl;
        return 1;
    }

    if(equal(aliceDerivedKey.begin(), aliceDerivedKey.end(), bobDerivedKey.begin(), bobDerivedKey.end())){
        cout << "match" << endl;
    }
    else{
        cout << "mismatch" << endl;
    }

    return 0;
}