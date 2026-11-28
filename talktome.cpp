#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

using namespace std;

// sending
bool sendAll(int connection, const string& message)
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

        totalSent += static_cast<size_t>(sent);
    }

    return true;
}

// receiving
void receiveMessages(int connection)
{
    char buffer[1024];
    string pending;

    while (true)
    {
        ssize_t bytesReceived = recv(
            connection,
            buffer,
            sizeof(buffer),
            0
        );

        pending.append(
            buffer,
            static_cast<size_t>(bytesReceived)
        );

        size_t newlinePosition;

        while ((newlinePosition = pending.find('\n'))
               != string::npos)
        {
            string message = pending.substr(0, newlinePosition);

            cout << "\nThem: " << message << endl;

            pending.erase(0, newlinePosition + 1);
        }
    }
}

int main(int argc, char* argv[])
{

    string mode = argv[1];
    int connection = socket(AF_INET, SOCK_STREAM, 0);

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(54000);

    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);

    if (mode == "server")
    {
        int enable = 1;

        setsockopt(connection, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
        bind(connection, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        listen(connection, 1);

        cout << "Waiting for connection..." << endl;

        int clientConnection = accept(connection, nullptr, nullptr);

        close(connection);
        connection = clientConnection;

        cout << "Client is connected!!!!" << endl;
    }
    else
    {
        cout << "Connecting to server..." << endl;
        connect(connection, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        cout << "Connected!" << endl;
    }

    cout << "Type a message" << endl;

    thread receiver(receiveMessages, connection);

    string message;

    while (getline(cin, message))
    {
        if (message == "/quit")
        {
            break;
        }

        message += '\n';
        sendAll(connection, message);
    }

    shutdown(connection, SHUT_RDWR);
    receiver.join();

    close(connection);

    cout << "byeeeeee!" << endl;

    return 0;
}