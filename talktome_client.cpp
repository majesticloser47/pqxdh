#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <thread>

using namespace std;

constexpr int PORT = 54000;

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
            cout << "\n" << message << endl;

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
    if(username == "bob"){
        keyCommand = "PUBLISH Bob this-is-the-key-bundle\n";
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