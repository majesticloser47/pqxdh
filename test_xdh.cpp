#include "xdh.h"

using namespace std;

int main()
{
    X25519KeyPair bobKeys = generateKeyPair();

    cout << "Bob's X25519 key pair has been generated.\n";
    cout << "Private key size: " << bobKeys.privateKey.size() << " bytes\n";
    cout << "Public key size: " << bobKeys.publicKey.size() << " bytes\n";

    return 0;
}