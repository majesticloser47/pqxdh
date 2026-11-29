#include "xdh.h"

using namespace std;

int main()
{
    X25519KeyPair aliceKeys = generateKeyPair();
    X25519KeyPair bobKeys = generateKeyPair();

    SecByteBlock aliceSharedSecret = computeSharedSecret(aliceKeys.privateKey, bobKeys.publicKey);
    SecByteBlock bobSharedSecret = computeSharedSecret(bobKeys.privateKey, aliceKeys.publicKey);

    if(aliceSharedSecret.size() != bobSharedSecret.size()){
        cout << "size mismatch" << endl;
        return 1;
    }

    if(equal(aliceSharedSecret.begin(), aliceSharedSecret.end(), bobSharedSecret.begin(), bobSharedSecret.end())){
        cout << "match" << endl;
    }
    else{
        cout << "mismatch" << endl;
    }

    return 0;
}