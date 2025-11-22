#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdint.h>
#include <openssl/ssl.h>
#include <openssl/err.h> 

#define PROXY   "127.0.0.1"
#define PROXYPORT    9050


//functions
int TLS_config();
int SOCKS5_handshake();
int SOCKS5_request();
int create_HTTP_request(int choice,char route[100]);
void HTTP_request();


//global variables
SSL_CTX *ctx = NULL;
SSL *ssl = NULL;
BIO *bio = NULL;
int s, port;
char *host;
int RET;

size_t tosend;
ssize_t sent_total;
char req[512];

// type defines
typedef uint8_t int8; // 1 byte
typedef uint16_t int16; // 2 bytes
typedef uint32_t int32; // 4 bytes


typedef struct sockaddr_in sockaddrin;
typedef struct handshake_response hresp;
sockaddrin sk;


/*
Tor is a socks5 proxy.

here is the socks5 rfc
https://datatracker.ietf.org/doc/html/rfc1928

if using sockets I will need to

   1. connect to tor (127.0.0.1:9050 by default)
    2. Send authentication (5,1,0) see rfc part 3
    3. Receive the tor response (5,0) see rfc part 3
    4. Send Client's Connection request (5,1,0,3 + host length + a binary representation of the host and port) see rfc part 4
    5. receive the tor response (5,0,0,1,0,0,0,0,0,0) see rfc part 6 (there can be a bunch of errors here, so watch out)
    6. Send a binary representation of a http request to tor (Tor will forward this to the destination)
    7. Receive the http response (will send the header first then the web page)
*/


//Handshake request:
/*
The client connects to the server, and sends a version
identifier/method selection message:

                   +----+----------+----------+
                   |VER | NMETHODS | METHODS  |
                   +----+----------+----------+
                   | 1  |    1     | 1 to 255 |
                   +----+----------+----------+
*/





//Handshake response:
/*
 The server selects from one of the methods given in METHODS, and
   sends a METHOD selection message:

                         +----+--------+
                         |VER | METHOD |
                         +----+--------+
                         | 1  |   1    |
                         +----+--------+

   If the selected METHOD is X'FF', none of the methods listed by the
   client are acceptable, and the client MUST close the connection.

*/
struct handshake_response{
    int8 _;
    int8 method;
};




// Request to connect to host:
/*
Requests:
        +----+-----+-------+------+----------+----------+
        |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
        +----+-----+-------+------+----------+----------+
        | 1  |  1  | X'00' |  1   | Variable |    2     |
        +----+-----+-------+------+----------+----------+
*/




// Response:
/*
 The SOCKS request information is sent by the client as soon as it has
   established a connection to the SOCKS server, and completed the
   authentication negotiations.  The server evaluates the request, and
   returns a reply formed as follows:
   Response:

        +----+-----+-------+------+----------+----------+
        |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
        +----+-----+-------+------+----------+----------+
        | 1  |  1  | X'00' |  1   | Variable |    2     |
        +----+-----+-------+------+----------+----------+

*/




//Links thats helped me:

// https://stackoverflow.com/questions/79790626/general-socks-server-failure-when-sending-a-domain-request-via-tor-in-c  --> stackoverflow - I asked this question
// https://checkip.amazonaws.com/  --> to check ip to ensure the tor proxy works