#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <iostream>
#include <string>
#include <vector>

#include <unordered_map>

using namespace std;

constexpr int PORT = 54000;

struct Client
{
    int socket;
    int id;
    string pending;
};

bool sendFullMessage(int socket, const string& message)
{
    size_t totalSent = 0;

    while (totalSent < message.size())
    {
        ssize_t sent = send(
            socket,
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

void broadcast(const vector<Client>& clients, int senderSocket, const string& message)
{
    for (const Client& client : clients)
    {
        if (client.socket != senderSocket)
        {
            sendFullMessage(client.socket, message);
        }
    }
}

int main()
{
    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);

    if (serverSocket == -1)
    {
        perror("Socket creation failed");
        return 1;
    }

    int enable = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);

    if (bind(serverSocket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == -1 ||
        listen(serverSocket, 10) == -1)
    {
        perror("Server setup failed");
        close(serverSocket);
        return 1;
    }

    cout << "Server listening on 127.0.0.1:" << PORT << endl;

    vector<Client> clients;

    // prekey bundle for bob, in this case
    unordered_map<string, string> preKeyBundles;

    int nextClientId = 1;

    while (true)
    {
        vector<pollfd> watchedSockets;
        watchedSockets.push_back({serverSocket, POLLIN, 0});

        for (const Client& client : clients)
        {
            watchedSockets.push_back({client.socket, POLLIN, 0});
        }

        if (poll(watchedSockets.data(), watchedSockets.size(), -1) == -1)
        {
            perror("Poll failed");
            break;
        }

        // Process in reverse so removing a client does not shift unprocessed clients.
        for (size_t i = clients.size(); i > 0; --i)
        {
            size_t clientIndex = i - 1;
            short events = watchedSockets[clientIndex + 1].revents;

            if (events == 0)
            {
                continue;
            }

            Client& client = clients[clientIndex];
            char buffer[1024];

            ssize_t bytesReceived = recv(client.socket, buffer, sizeof(buffer), 0);

            if (bytesReceived <= 0)
            {
                cout << "Client " << client.id << " disconnected." << endl;
                close(client.socket);
                clients.erase(clients.begin() + clientIndex);
                continue;
            }

            client.pending.append(buffer, static_cast<size_t>(bytesReceived));

            size_t newlinePosition;

            while ((newlinePosition = client.pending.find('\n')) != string::npos)
            {
                string message = client.pending.substr(0, newlinePosition);
                client.pending.erase(0, newlinePosition + 1);

                //plan of action - the message from a client commands in this form - COMMAND Username payload
                if(message.rfind("PUBLISH ", 0) == 0){
                    size_t separator = message.find(' ', 8); //find the next space
                    string username = message.substr(8, separator-8); //next space - current space(8) is the username substr
                    string payload = message.substr(separator + 1);//everything after that becomes payload
                    
                    preKeyBundles[username] = payload;
                    cout << "Stored payload data for: " << username << endl;
                    sendFullMessage(client.socket, "Server: Stored payload for "+username+"\n");
                }
                else if(message.rfind("GET_PREKEY ", 0) == 0){
                    string username = message.substr(11);
                    cout << "Username to look for: " << username << endl;
                    auto bundle = preKeyBundles.find(username);
                    string outgoingMessage;
                    if(bundle == preKeyBundles.end()){
                        outgoingMessage = "Server: Prekey bundle not foudn\n";
                    }
                    else{
                        outgoingMessage = "BUNDLE " + username + " " + bundle->second +"\n";
                    }
                    if(!sendFullMessage(client.socket, outgoingMessage)){
                        cerr << "Could not send bundle to Alice" << endl;
                    }
                }
                else{
                    string outgoing ="Client " + to_string(client.id) + ": " + message + "\n";
                    cout << outgoing;
                    broadcast(clients, client.socket, outgoing);
                }
            }
        }

        if (watchedSockets[0].revents & POLLIN)
        {
            int clientSocket = accept(serverSocket, nullptr, nullptr);

            if (clientSocket == -1)
            {
                perror("Accept failed");
                continue;
            }

            clients.push_back({clientSocket, nextClientId++, ""});
            const Client& client = clients.back();

            cout << "Client " << client.id << " connected." << endl;

            string welcome = "Server: You are client " + to_string(client.id) + "\n";
            sendFullMessage(client.socket, welcome);
        }
    }

    for (const Client& client : clients)
    {
        close(client.socket);
    }

    close(serverSocket);
    return 0;
}