//Jack Young, CPSC 3600 Networking
//Dr. Drachova, 10/9/2025

#include <stdbool.h>
#include <stdio.h>
#include <sys/socket.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/types.h>
#include <netdb.h>

     // Handle error with user msg
void DieWithUserMessage(const char *msg, const char *detail);
     // Handle error with sys msg
void DieWithSystemMessage(const char *msg);
     // Print socket address
void PrintSocketAddress(const struct sockaddr *address, FILE *stream);
     // Test socket address equality
bool SockAddrsEqual(const struct sockaddr *addr1, const struct sockaddr *addr2);
     // Create, bind, and listen a new TCP server socket
int SetupTCPServerSocket(const char *service);
     // Accept a new TCP connection on a server socket
int AcceptTCPConnection(int servSock, const char *server_name, char *shift, char *show_encryption, char* choice);
     // Handle new TCP client
void HandleTCPClient(int clntSocket, const char *server_name, char *shift, char *show_encryption, char* choice);
     // Create and connect a new TCP client socket
int SetupTCPClientSocket(const char *server, const char *service, const char *client_name, char *choice, char *shift, char *show_encryption);

enum sizeContraints {
	     MAXSTRINGLEGNTH = 128,
	     BUFSIZE = 512,
     };


void DieWithUserMessage(const char *msg, const char *detail) {
	  fputs(msg, stderr);
	    fputs(": ", stderr);
	      fputs(detail, stderr);
	        fputc('\n', stderr);
		  exit(1);
}

void DieWithSystemMessage(const char *msg) {
	  perror(msg);
	    exit(1);
}

void PrintSocketAddress(const struct sockaddr *address, FILE *stream) {
  // Test for address and stream
  if (address == NULL || stream == NULL)
    return;

  void *numericAddress; // Pointer to binary address
  // Buffer to contain result (IPv6 sufficient to hold IPv4)
  char addrBuffer[INET6_ADDRSTRLEN];
  in_port_t port; // Port to print
  // Set pointer to address based on address family
  switch (address->sa_family) {
  case AF_INET:
    numericAddress = &((struct sockaddr_in *) address)->sin_addr;
    port = ntohs(((struct sockaddr_in *) address)->sin_port);
    break;
  case AF_INET6:
    numericAddress = &((struct sockaddr_in6 *) address)->sin6_addr;
    port = ntohs(((struct sockaddr_in6 *) address)->sin6_port);
    break;
  default:
    fputs("[unknown type]", stream);    // Unhandled type
    return;
  }
  // Convert binary to printable address
  if (inet_ntop(address->sa_family, numericAddress, addrBuffer,
      sizeof(addrBuffer)) == NULL)
    fputs("[invalid address]", stream); // Unable to convert
  else {
    fprintf(stream, "%s", addrBuffer);
    if (port != 0)                // Zero not valid in any socket addr
      fprintf(stream, "-%u", port);
  }
}

bool SockAddrsEqual(const struct sockaddr *addr1, const struct sockaddr *addr2) {
  if (addr1 == NULL || addr2 == NULL)
    return addr1 == addr2;
  else if (addr1->sa_family != addr2->sa_family)
    return false;
  else if (addr1->sa_family == AF_INET) {
    struct sockaddr_in *ipv4Addr1 = (struct sockaddr_in *) addr1;
    struct sockaddr_in *ipv4Addr2 = (struct sockaddr_in *) addr2;
    return ipv4Addr1->sin_addr.s_addr == ipv4Addr2->sin_addr.s_addr
        && ipv4Addr1->sin_port == ipv4Addr2->sin_port;
  } else if (addr1->sa_family == AF_INET6) {
    struct sockaddr_in6 *ipv6Addr1 = (struct sockaddr_in6 *) addr1;
    struct sockaddr_in6 *ipv6Addr2 = (struct sockaddr_in6 *) addr2;
    return memcmp(&ipv6Addr1->sin6_addr, &ipv6Addr2->sin6_addr,
        sizeof(struct in6_addr)) == 0 && ipv6Addr1->sin6_port
        == ipv6Addr2->sin6_port;
  } else
    return false;
}


void * encrypt (void *param, int shift){
  //char *letter = NULL;
  char *msg = param;  // cast void* to char*
    for (int i = 0; msg[i] != '\0'; i++) {
        // shift only printable letters (optional)
        if ((msg[i] >= 'a' && msg[i] <= 'z')) {
            msg[i] = 'a' + (msg[i] - 'a' + shift) % 26;
        } else if ((msg[i] >= 'A' && msg[i] <= 'Z')) {
            msg[i] = 'A' + (msg[i] - 'A' + shift) % 26;
        }
        // otherwise leave it unchanged
    }
    return NULL;
}

void *decrypt(void *param, int shift) {
    char *msg = param;
    for (int i = 0; msg[i] != '\0'; i++) {
        if (msg[i] >= 'a' && msg[i] <= 'z') {
            msg[i] = 'a' + (msg[i] - 'a' - shift + 26) % 26;
        } else if (msg[i] >= 'A' && msg[i] <= 'Z') {
            msg[i] = 'A' + (msg[i] - 'A' - shift + 26) % 26;
        }
    }
    return NULL;
}


int SetupTCPClientSocket(const char *host, const char *service, const char *client_name, char *choice, char* shift, char *show_encryption) {

  //char choice_buffer[5]; 
  // Tell the system what kind(s) of address info we want
  struct addrinfo addrCriteria;                   // Criteria for address match
  memset(&addrCriteria, 0, sizeof(addrCriteria)); // Zero out structure
  addrCriteria.ai_family = AF_UNSPEC;             // v4 or v6 is OK
  addrCriteria.ai_socktype = SOCK_STREAM;         // Only streaming sockets
  addrCriteria.ai_protocol = IPPROTO_TCP;         // Only TCP protocol

  // Get address(es)
  struct addrinfo *servAddr; // Holder for returned list of server addrs
  int rtnVal = getaddrinfo(host, service, &addrCriteria, &servAddr);
  if (rtnVal != 0)
    DieWithUserMessage("getaddrinfo() failed", gai_strerror(rtnVal));

  int sock = -1;
  for (struct addrinfo *addr = servAddr; addr != NULL; addr = addr->ai_next) {
    // Create a reliable, stream socket using TCP
    sock = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
    if (sock < 0)
      continue;  // Socket creation failed; try next address

    // Establish the connection to the server
    if (connect(sock, addr->ai_addr, addr->ai_addrlen) == 0)
     
      break;     // Socket connection succeeded; break and return socket

    close(sock); // Socket connection failed; try next address
    sock = -1;
  }

  freeaddrinfo(servAddr); // Free addrinfo allocated in getaddrinfo()
  
  if (sock >= 0 && client_name != NULL) {
        //Send our username
        ssize_t sent = send(sock, client_name, strlen(client_name), 0);
        if (sent != (ssize_t)strlen(client_name))
            DieWithUserMessage("send() failed", "Could not send full username");

        //Wait for the other user's name
        char other_name[128] = {0};
        ssize_t recvd = recv(sock, other_name, sizeof(other_name)-1, 0);
        if (recvd <= 0)
            DieWithUserMessage("recv() failed", "Could not receive other user's name");

        printf("***************************************\n");
        printf("Welcome to Secure Communication System, %s!\n", client_name);
        printf("Please select from the menu below.\n");
        //printf("%s is currently online\n", other_name);
        printf("***************************************\n");
        printf("1. Secure Chat\n2. Secure File Transfer\nEnter choice(1 or 2): ");
        fgets(choice, 3, stdin);
        
       char combo[32];
       snprintf(combo, sizeof(combo), "%s %s %s", choice, shift, show_encryption ? show_encryption : "n");
       send(sock, combo, strlen(combo), 0);

        if(strstr(choice, "1") != NULL){
             //Print welcome message

            printf("***************************************\n");
            printf("Welcome to Simple Chat, %s!\n", client_name);
            printf("Please select from the menu below.\n");
            printf("%s is currently online\n", other_name);
            printf("***************************************\n");
        }
    }
  
  return sock;
}

static const int MAXPENDING = 5; // Maximum outstanding connection requests

int SetupTCPServerSocket(const char *service) {
  // Construct the server address structure
  struct addrinfo addrCriteria;                   // Criteria for address match
  memset(&addrCriteria, 0, sizeof(addrCriteria)); // Zero out structure
  addrCriteria.ai_family = AF_UNSPEC;             // Any address family
  addrCriteria.ai_flags = AI_PASSIVE;             // Accept on any address/port
  addrCriteria.ai_socktype = SOCK_STREAM;         // Only stream sockets
  addrCriteria.ai_protocol = IPPROTO_TCP;         // Only TCP protocol

  struct addrinfo *servAddr; // List of server addresses
  int rtnVal = getaddrinfo(NULL, service, &addrCriteria, &servAddr);
  if (rtnVal != 0)
    DieWithUserMessage("getaddrinfo() failed", gai_strerror(rtnVal));

  int servSock = -1;
  for (struct addrinfo *addr = servAddr; addr != NULL; addr = addr->ai_next) {
    // Create a TCP socket
    servSock = socket(addr->ai_family, addr->ai_socktype,
        addr->ai_protocol);
    if (servSock < 0)
      continue;       // Socket creation failed; try next address

    // Bind to the local address and set socket to listen
    if ((bind(servSock, addr->ai_addr, addr->ai_addrlen) == 0) &&
        (listen(servSock, MAXPENDING) == 0)) {
      // Print local address of socket
      struct sockaddr_storage localAddr;
      socklen_t addrSize = sizeof(localAddr);
      if (getsockname(servSock, (struct sockaddr *) &localAddr, &addrSize) < 0)
        DieWithSystemMessage("getsockname() failed");
      break;       // Bind and listen successful
    }

    close(servSock);  // Close and try again
    servSock = -1;
  }

  // Free address list allocated by getaddrinfo()
  freeaddrinfo(servAddr);

  return servSock;
}

int AcceptTCPConnection(int servSock, const char *server_name, char* shift, char *show_encryption, char *choice) {
  struct sockaddr_storage clntAddr; // Client address
  // Set length of client address structure (in-out parameter)
  socklen_t clntAddrLen = sizeof(clntAddr);

  // Wait for a client to connect
  int clntSock = accept(servSock, (struct sockaddr *) &clntAddr, &clntAddrLen);
  if (clntSock < 0)
    DieWithSystemMessage("accept() failed");

  // clntSock is connected to a client!
  //Receive client name
    char client_name[128] = {0};
    ssize_t recvd = recv(clntSock, client_name, sizeof(client_name)-1, 0);
    if (recvd <= 0)
        DieWithUserMessage("recv() failed", "Could not get client name");

    //Send name back to client
    ssize_t sent = send(clntSock, server_name, strlen(server_name), 0);
    if (sent != (ssize_t)strlen(server_name))
        DieWithUserMessage("send() failed", "Could not send server name");

    //char choice[5] = {0};

    //ssize_t recvd_choice = recv(clntSock, choice, sizeof(choice) - 1, 0);
    //ssize_t recvd_shift = recv(clntSock, shift, 2, 0);
    //ssize_t recvd_show_encryption = recv(clntSock, show_encryption, 2, 0);

    char combo[32] = {0};
    ssize_t combo_recvd = recv(clntSock, combo, sizeof(combo) - 1, 0);

    //if (choice <= 0)
        //DieWithUserMessage("recv() failed", "Could not receive user choice");
    combo[combo_recvd] = '\0';
    sscanf(combo, "%s %s %s", choice, shift, show_encryption);

    if(strstr(choice, "1") != NULL){
    //Print welcome message on server
    printf("***************************************\n");
    printf("Welcome to SimpleChat, %s!\n", server_name);
    printf("%s is currently online\n", client_name);
    printf("***************************************\n");
    }
  return clntSock;
}

void HandleTCPClient(int clntSock, const char *server_name, char *shift, char *show_encryption, char *choice) {
    //create buffers for received messages, server normal message, and goodbye message
    char buffer[2500];
    char message[1024];
    char sendBuffer[2500];
    char byebuffer[100];
    char bye[5];
    int shift_val = atoi(shift);
    strcpy(bye, "Bye!");
//infinite loop, run until connection terminated via bye

    while (1) {
	//receive first client message    
        int numBytesRcvd = recv(clntSock, buffer, sizeof(buffer) - 1, 0);
        if (numBytesRcvd < 0) DieWithSystemMessage("recv() failed");
        if (numBytesRcvd == 0) break; // client disconnected
        //null terminate received message and print
        buffer[numBytesRcvd] = '\0';
        //printf("Buffer: %s\n", buffer);

        char *colon = strchr(buffer, ':');
        if (colon != NULL) {
          char *msgStart = colon + 1;
          if (*msgStart == ' ') msgStart++;

          // try to locate the *last* closing parenthesis
          char *closeParen = strrchr(msgStart, ')');
          char *openParen = NULL;

        if (closeParen != NULL) {
        // walk backwards to find matching '('
          for (char *p = closeParen; p >= msgStart; p--) {
            if (*p == '(') {
                openParen = p;
                break;
            }
        }
    }

    if (openParen != NULL && closeParen > openParen) {
        // decrypt only up to the '(' (excluding it)
        *openParen = '\0';  // temporarily terminate before '('
        decrypt(msgStart, shift_val);
        *openParen = '(';   // restore string
    } else {
        // no parentheses found at the end, decrypt entire message
        decrypt(msgStart, shift_val);
    }}

    if(strstr(choice, "1") != NULL){
     /*   char *colon = strchr(buffer, ':');
        if (colon != NULL) {
          // move one char past ':' (to skip the space if you have ": ")
            char *msgStart = colon + 1;
            if (*msgStart == ' ') msgStart++;
            
            // decrypt only the message part
          
            decrypt(msgStart, shift_val);   
}*/

        printf("%s\n", buffer);
	//if client message contains "See you later!"
        if (strstr(buffer, "See you later!") != NULL) {
	//memset bye buffer	
        memset(byebuffer, 0, sizeof(byebuffer));
	//put together bye message
        snprintf(byebuffer, sizeof(byebuffer), "%s: Bye!", server_name);
	//send bye message 
        encrypt(byebuffer, shift_val);    

        send(clntSock, byebuffer, strlen(byebuffer), 0);
	//print on server side
        decrypt(byebuffer, shift_val);
        printf("%s\n", byebuffer);
        close(clntSock);
        exit(0);
}
	//print name and get message
        printf("%s: ", server_name);
        fgets(message, sizeof(message), stdin);
        fflush(stdout);
        message[strcspn(message, "\n")] = '\0';
	//send message

        if(show_encryption != NULL && strstr(show_encryption, "y") != NULL){
            char encrypted[1024];
            strcpy(encrypted, message);
            encrypt(encrypted, shift_val);

            printf("\033[F");// move up one line
            printf("\033[K");

            printf("\r%s: %s (%s)\n", server_name, message, encrypted);
            fflush(stdout);
            encrypt(message, shift_val);
            snprintf(sendBuffer, sizeof(sendBuffer), "%s: %s (%s)", server_name, message, encrypted);

        }
        else{
        encrypt(message, shift_val);
        sprintf(sendBuffer, "%s: %s", server_name, message);
        }
        
        send(clntSock, sendBuffer, strlen(sendBuffer), 0);

    }
  }
    close(clntSock);
}

int main(int argc, char *argv[]) {
    //create char pointers for command line arguments	
    char *mode = NULL;      
    char *port = NULL;      
    char *name = NULL;      
    char *serverIP = NULL;  
    char *key = NULL;
    char *show_encryption = NULL;

    int opt;
    //use getopt() to intake command line arguments
    while ((opt = getopt(argc, argv, "CSp:u:i:k:e:")) != -1) {
        switch (opt) {
            case 'C':
                mode = "C";
                break;
            case 'S':
                mode = "S";
                break;
            case 'p':
                port = optarg;
                break;
            case 'u':
                name = optarg;
                break;
            case 'i':
                serverIP = optarg;
                break;
            case 'k':
                key = optarg;
                break;
            case 'e':
                show_encryption = optarg;
                break;
            default:
                fprintf(stderr, "Incorrect command line argument syntax\n");
                exit(EXIT_FAILURE);
        }
    }
    //error handling
    if (!mode || !port || !name || (mode[0] == 'C' && !serverIP)) {
        fprintf(stderr, "Missing required arguments!\n");
        exit(EXIT_FAILURE);
    }
	//client mode
    if (mode[0] == 'C') {
        char *choice =  malloc(3);
        int shift = atoi(key);

	//create socket    
        int sock = SetupTCPClientSocket(serverIP, port, name, choice, key, show_encryption);
        if (sock < 0) DieWithUserMessage("SetupTCPClientSocket() failed", "unable to connect");
	//create buffers for received message, message input, and complete message
        char buffer[2500];
        char message[1024];
        char sendBuffer[2500];
	
    if(strstr(choice, "1") != NULL){

        while (1) {
	    //print name and take in user input	
            printf("%s: ", name);
            fflush(stdout);
            fgets(message, sizeof(message), stdin);
            message[strcspn(message, "\n")] = '\0';

            if(show_encryption != NULL && strstr(show_encryption, "y") != NULL){

            char encrypted[1024];
            strcpy(encrypted, message);
            encrypt(encrypted, shift);

            printf("\033[F");// move up one line
            printf("\033[K");

            printf("\r%s: %s (%s)\n", name, message, encrypted);
            fflush(stdout);
            encrypt(message, shift);
            snprintf(sendBuffer, sizeof(sendBuffer), "%s: %s (%s)", name, message, encrypted);
            }
            
            else{
            encrypt(message, shift);
            snprintf(sendBuffer, sizeof(sendBuffer), "%s: %s", name, message);
            }

            send(sock, sendBuffer, strlen(sendBuffer), 0);
	    //memset buffer, and received message from server
            memset(buffer, 0, sizeof(buffer));
            ssize_t bytes_received = recv(sock, buffer, sizeof(buffer) - 1, 0);
            if (bytes_received <= 0) {
                break; // server disconnected
            }
            //if message is bye message, print it and disconnect
            //decrypt(buffer, shift);
	    
	   decrypt(buffer, shift);

            if(strstr(buffer, "Bye!") != NULL){
               //decrypt(buffer, shift);
               printf("%s\n", buffer);
               close(sock);
               exit(0);
          }

	    encrypt(buffer, shift);

            char *colon = strchr(buffer, ':');
            if (colon != NULL) {
              char *msgStart = colon + 1;
              if (*msgStart == ' ') msgStart++;

              // try to locate the *last* closing parenthesis
              char *closeParen = strrchr(msgStart, ')');
              char *openParen = NULL;

            if (closeParen != NULL) {
          // walk backwards to find matching '('
            for (char *p = closeParen; p >= msgStart; p--) {
              if (*p == '(') {
                openParen = p;
                break;
            }
        }
    }

    if (openParen != NULL && closeParen > openParen) {
        // decrypt only up to the '(' (excluding it)
        *openParen = '\0';  // temporarily terminate before '('
        decrypt(msgStart, shift);
        *openParen = '(';   // restore string
    } else {
        // no parentheses found at the end, decrypt entire message
        decrypt(msgStart, shift);
    }}
      
	    //else, print received message
            buffer[bytes_received] = '\0';
            printf("%s\n", buffer);
        }

        close(sock);
    }}
    //server mode
    else if (mode[0] == 'S') {
	//create server socket
        char *shift = malloc(3);
        char *show_encryption_copy = malloc(3);
        char *choice = malloc(3);

        int servSock = SetupTCPServerSocket(port);
        if (servSock < 0) DieWithUserMessage("SetupTCPServerSocket() failed", port);
	//infinite loop
        while(1) {
	    //accept connection and handle client	
            int clntSock = AcceptTCPConnection(servSock, name, shift, show_encryption_copy, choice);
            HandleTCPClient(clntSock, name, shift, show_encryption_copy, choice);
            close(clntSock);
        }

        close(servSock);
    }

    return 0;
}
