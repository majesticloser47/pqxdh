#include "signature.h"
#include "xdh.h"

#include <cryptopp/secblock.h>

#include <exception>
#include <iostream>
using namespace std;
using namespace CryptoPP;
int main()
{
    try
    {
        X25519KeyPair bobIdentity = generateKeyPair();

        CryptoPP::byte text[] = {
            'A', 'b', 'h', 'a', 'y'
        };

        SecByteBlock message(text, sizeof(text));

        SecByteBlock signature = signMessage(
            bobIdentity.privateKey,
            message
        );

        if (!verifyMessage(bobIdentity.publicKey, message, signature))
        {
            cerr << "Original message: verification failed" << endl;
            return 1;
        }

        cout << "Original message: verification passed" << endl;

        // Change one byte and verify again.
        message[0] ^= 0x01;

        if (verifyMessage(bobIdentity.publicKey, message, signature))
        {
            cerr << "Changed message: unexpectedly passed" << endl;
            return 1;
        }

        cout << "Changed message: verification correctly failed" << endl;
    }
    catch (exception& error)
    {
        cerr << "Error: " << error.what() << endl;
        return 1;
    }

    return 0;
}