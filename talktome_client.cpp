#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <thread>

#include "xdh.h"
#include "kem.h"
#include "signature.h"
#include <algorithm>
#include <exception>
#include<sstream>

using namespace std;
using namespace CryptoPP;

constexpr int PORT = 54000;

struct BobKeys{
    X25519KeyPair identityKeys;
    X25519KeyPair signedPreKeys;
    X25519KeyPair oneTimePreKeys;
    KEMKeyPair kemPreKeys;
};

//making this to retain bob's verified bundle even after bob goes offline
struct BobVerifiedBundle{
    SecByteBlock identityPublicKey;
    SecByteBlock signedPrekeyPublicKey;
    SecByteBlock oneTimePrekeyPublicKey;
    SecByteBlock kemPrekeyPublicKey;
};

bool sendFullMessage(int connection, const string& message)
{
    size_t totalSent = 0;

    while (totalSent < message.size())
    {
        ssize_t sent = send(
            connection,
            message.data() + totalSent,
            message.size() - totalSent,
            MSG_NOSIGNAL
        );

        if (sent <= 0)
        {
            return false;
        }

        totalSent += static_cast<size_t>(sent);
    }

    return true;
}

string SecByteBlockToHex(SecByteBlock& bytes){
    string digits = "0123456789abcdef";
    string result;

    result.reserve(bytes.size() * 2);

    for (size_t i = 0; i < bytes.size(); ++i){
        unsigned char value = bytes[i];

        result += digits[value >> 4];
        result += digits[value & 0x0f];
    }

    return result;
}

bool HexToSecByteBlock(string& text, SecByteBlock& output){
    auto hexValue = [](char character) -> int
    {
        if (character >= '0' && character <= '9'){
            return character - '0';
        }

        if (character >= 'a' && character <= 'f'){
            return character - 'a' + 10;
        }

        if (character >= 'A' && character <= 'F'){
            return character - 'A' + 10;
        }

        return -1;
    };

    for (size_t i = 0; i < output.size(); ++i)
    {
        int high = hexValue(text[i * 2]);
        int low = hexValue(text[i * 2 + 1]);
        if (high == -1 || low == -1){
            return false;
        }
        output[i] = static_cast<CryptoPP::byte>((high << 4) | low);
    }
    return true;
}

SecByteBlock encodePublicKey(unsigned char type, SecByteBlock& publicKey){
    SecByteBlock encoded(1 + publicKey.size());
    encoded[0] = type;
    copy(publicKey.begin(), publicKey.end(), encoded.begin()+1);
    return encoded;
}


bool verifyKeyBundle(string& payload, BobVerifiedBundle& verifiedBundle){
    std::istringstream input(payload); //reads space separated fields from received payload
    string command, username, identityHex, preKeyHex, oneTimeKeyHex, kemPreKeyHex, preKeySignatureHex, kemPreKeySignatureHex, extra;

    if(!(input >> command >> username  >> identityHex >> preKeyHex >> oneTimeKeyHex >> kemPreKeyHex >> preKeySignatureHex >> kemPreKeySignatureHex)){
        cerr << "Missing fields in bundle. \n";
        return false;
    }

    if(input >> extra){
        cerr << "etxra fields in bundle\n";
        return false;
    }

    if(command != "BUNDLE"){
        cerr << "bundle header not valid\n";
        return false;
    }

    SecByteBlock identityPublicKey(32), encodedPreKey(33), oneTimePreKey(32), encodedKEMPreKey(1569), preKeySignature(64), kemPreKeySignature(64);
    if(!HexToSecByteBlock(identityHex, identityPublicKey) || 
        !HexToSecByteBlock(preKeyHex, encodedPreKey) ||
        !HexToSecByteBlock(oneTimeKeyHex, oneTimePreKey) ||
        !HexToSecByteBlock(kemPreKeyHex, encodedKEMPreKey) ||
        !HexToSecByteBlock(preKeySignatureHex, preKeySignature) ||
        !HexToSecByteBlock(kemPreKeySignatureHex, kemPreKeySignature)){
        cerr << "Bundle parse failed" << endl;
        return false;
    }

    if(!verifyMessage(identityPublicKey, encodedPreKey, preKeySignature)){
        cerr << "X25519 Pre key signature invalid." << endl;
        return false;
    }

    if(!verifyMessage(identityPublicKey, encodedKEMPreKey, kemPreKeySignature)){
        cerr << "KEM Pre key signature invalid." << endl;
        return false;
    }
    cout << "Bob's X25519 curve signature valid!" << endl;
    cout << "Bob's KEM Prekey signature valid" << endl;

    verifiedBundle.identityPublicKey = identityPublicKey;
    verifiedBundle.signedPrekeyPublicKey = SecByteBlock(encodedPreKey.data() + 1, encodedPreKey.size() - 1);
    verifiedBundle.oneTimePrekeyPublicKey = oneTimePreKey;
    verifiedBundle.kemPrekeyPublicKey = SecByteBlock(encodedKEMPreKey.data() + 1, encodedKEMPreKey.size() - 1);

    return true;
}

void receiveMessages(int connection)
{
    char buffer[1024];
    string pending;

    while (true)
    {
        ssize_t bytesReceived = recv(connection, buffer, sizeof(buffer), 0);

        if (bytesReceived <= 0)
        {
            break;
        }

        pending.append(buffer, static_cast<size_t>(bytesReceived));

        size_t newlinePosition;

        while ((newlinePosition = pending.find('\n')) != string::npos)
        {
            string message = pending.substr(0, newlinePosition);
            if(message.rfind("BUNDLE ", 0) == 0){
                BobVerifiedBundle verifiedBundle;
                cout << "BUNDLE Received for Bob" << endl;
                if(!verifyKeyBundle(message, verifiedBundle)){
                    cerr << "Bundle verification failed for Bob" << endl;
                }
                else{
                    cout << "Bob's verified bundle of keys retained" << endl;
                    cout << "Key sizes: " << endl;
                    cout << "Identity: " << verifiedBundle.identityPublicKey.size() << endl;
                    cout << "Signed prekey: " << verifiedBundle.signedPrekeyPublicKey.size() << endl;
                    cout << "One time prekey: " << verifiedBundle.oneTimePrekeyPublicKey.size() << endl;
                    cout << "KEM Prekey: "  << verifiedBundle.kemPrekeyPublicKey.size() << endl;
                }
            }
            else{
                cout << "\n" << message << endl;
            }
            pending.erase(0, newlinePosition + 1);
        }
    }
}

int main(int argc, char* argv[])
{

    //trying to pass the user name (alice/bob) as part of the command line args
    if(argc != 2){
        cerr << "Usage: ./talktome_client alice/bob\n";
        return 1;
    }
    string username = argv[1];

    if(username != "alice" && username != "bob"){
        cerr << "who's that? who's " << username << "?" << endl;
        return 1;
    }

    int connection = socket(AF_INET, SOCK_STREAM, 0);

    if (connection == -1)
    {
        perror("Socket creation failed");
        return 1;
    }

    sockaddr_in serverAddress{};
    serverAddress.sin_family = AF_INET;
    serverAddress.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &serverAddress.sin_addr);

    cout << "Connecting to server..." << endl;

    if (connect(connection, reinterpret_cast<sockaddr*>(&serverAddress), sizeof(serverAddress)) == -1)
    {
        perror("Connection failed");
        close(connection);
        return 1;
    }

    cout << "Connected!" << endl;

    string keyCommand;

    BobKeys bobKeys;

    if(username == "bob"){
        bobKeys = BobKeys{
            generateKeyPair(),
            generateKeyPair(),
            generateKeyPair(),
            generateKEMKeyPair()
        };

        SecByteBlock encodedPreKey = encodePublicKey(0x05, bobKeys.signedPreKeys.publicKey);
        SecByteBlock encodedKEMPreKey = encodePublicKey(0x06, bobKeys.kemPreKeys.publicKey);
        SecByteBlock preKeySignature = signMessage(bobKeys.identityKeys.privateKey, encodedPreKey);
        SecByteBlock kemPreKeySignature = signMessage(bobKeys.identityKeys.privateKey, encodedKEMPreKey);

        keyCommand = "PUBLISH Bob " 
        + SecByteBlockToHex(bobKeys.identityKeys.publicKey) + " "
        + SecByteBlockToHex(encodedPreKey) + " "
        + SecByteBlockToHex(bobKeys.oneTimePreKeys.publicKey) + " "
        + SecByteBlockToHex(encodedKEMPreKey) + " "
        + SecByteBlockToHex(preKeySignature) + " "
        + SecByteBlockToHex(kemPreKeySignature) + "\n"; 
    }
    else {
        keyCommand = "GET_PREKEY Bob\n";
    }
    if(!sendFullMessage(connection, keyCommand)){
        cerr << "Failed to send command...dont blame me, blame the system!";
        close(connection);
        return 1;
    }
    

    cout << "Send messages now!!" << endl;

    thread receiver(receiveMessages, connection);

    string message;

    while (getline(cin, message))
    {
        if (message == "/quit")
        {
            break;
        }

        message += '\n';

        if (!sendFullMessage(connection, message))
        {
            cout << "Failed to send message." << endl;
            break;
        }
    }

    shutdown(connection, SHUT_RDWR);
    receiver.join();
    close(connection);

    cout << "Disconnected." << endl;

    return 0;
}