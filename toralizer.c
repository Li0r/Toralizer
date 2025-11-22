#include "toralizer.h"

int main(int argc, char *argv[]){

	if (argc < 3){
		fprintf(stderr,"[?] Usage: %s <host> <port>\nConnects to Tor via SOCKS5 on the given host(eg. www.google.com) and port.\n",argv[0]);
		return -1;
	}
	host = argv[1];
	port = atoi(argv[2]);
	
	// Create socket, connect to Tor proxy, send handshake request to TOR proxy and receive handshake response.
	if(SOCKS5_handshake()!=0){
		RET = -1;
		goto clear;
	}

	// Build request, send it and get response.
	if(SOCKS5_request()!=0){
		RET = -1;
		goto clear;
	}

	// If HTTPS, then use TLS
	if(port==443){
		printf("\n[-] TLS handshake begins...\n");
		fflush(stdout);
		if(TLS_config()!=0){
			RET = -1;
			goto clear;
		}
		if (SSL_connect(ssl) < 1) {
			fprintf(stderr,"[!] TLS handshake failed\n");
			fflush(stdout);
			ERR_print_errors_fp(stderr);
			RET = -1;
			goto clear;
		}
		printf("[+] TLS handshake successful.\n");
	}

	// Choose and create HTTP request by setting the HTTP method and route.
	char route[100];
	int choice = 0;
	printf("[?] Enter from menu:\n\t[1] HEAD request\n\t[2] GET request\n");
	scanf("%d",&choice);
	printf("[?] Enter route (for root page type '/'):\n\t/");
	scanf("%s",route);
	create_HTTP_request(choice,route);

	// Send the configured HTTP request to the asked route based on HTTP / HTTPS.
	HTTP_request();
	RET = 0;

	// Exit and cleaning label
	clear:
		if (ssl)
			SSL_free(ssl);
		if (ctx) 
			SSL_CTX_free(ctx);
		if(s>=0){
			close(s);
			printf("[-] Connection is closed.\n");
		}
		return RET;
}




// Functions:
int TLS_config(){
	ctx = SSL_CTX_new(TLS_client_method());
		if (!ctx) {
			fprintf(stderr,"[!] Failed to create the SSL_CTX\n");
			return -1;
		}
		SSL_CTX_load_verify_locations(ctx, "tor-ca.crt", NULL);
		if (!SSL_CTX_set_default_verify_paths(ctx)) {
			fprintf(stderr,"[!] Failed to set the default trusted certificate store\n");
			return -1;
		}
		if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)) {
			printf("[!] Failed to set the minimum TLS protocol version\n");
			return -1;
		}
		ssl = SSL_new(ctx);
		if (!ssl) {
			printf("[!] Failed to create the SSL object\n");
			return -1;
		}
		bio = BIO_new_socket(s, BIO_NOCLOSE);
        if (!bio) {
            fprintf(stderr, "[!] Failed to create BIO from socket\n");
            return -1;
        }
		SSL_set_bio(ssl, bio, bio);
		if (!SSL_set1_host(ssl, host)) {
            fprintf(stderr, "[!] Failed to set hostname for TLS\n");
            return -1;
        }
		SSL_set_tlsext_host_name(ssl, host);
		return 0;
}


int SOCKS5_handshake(){
	int8 handshake[3];
	handshake[0] = 0x05;
	handshake[1] = 0x01; 
	handshake[2] = 0x00;

	s = socket(AF_INET,SOCK_STREAM,0);

	sk.sin_family = AF_INET;
	sk.sin_port = htons(PROXYPORT);
	sk.sin_addr.s_addr = inet_addr(PROXY);


	// Connect to TOR proxy
	if(connect(s,(struct sockaddr *)&sk,sizeof(sk))<0){
		perror("[!] Connect");
		fprintf(stderr,"[!] Connection failed.\n");
		return -1;
	}
	printf("[-] Connected succefully to Tor proxy at %s:%d\n",PROXY,PROXYPORT);


	// Send handshake request to TOR proxy
	if(send(s, handshake, 3, 0) < 0){
		perror("[!] Fail at sending");
		return -1;
	}
	printf("[-] Handshake have been sent.\n");


	// Receive handshake response
	hresp handshake_resp;
	int j = recv(s,&handshake_resp,sizeof(handshake_resp),0);
	if(j<2){
		fprintf(stderr, "[!] Handshake failed: incomplete response\n");
		return -1;
	}
	if(handshake_resp.method == 0xff){
		fprintf(stderr, "[!] Handshake failed: no acceptable methods\n");
		return -1;
	}
	printf(
		"[-] Handshake successful. Here are the different possible methods:\n"
		"	[] 0x00: NO AUTHENTICATION REQUIRED\n"
		"	[] 0x01: GSSAPI\n"
		"	[] 0x02: USERNAME/PASSWORD\n"
		"	[] 0x03-0x7F: IANA ASSIGNED\n"
		"	[] 0x80-0xFE: RESERVED FOR PRIVATE METHODS\n"
		"[->] Method returned: 0x%02X\n",
		handshake_resp.method
	);
	return 0;
}


int SOCKS5_request(){
	// Send request
	int8 requestB[512];
	int len = 0;

	requestB[len++] = 0x05;
	requestB[len++] = 0x01;
	requestB[len++] = 0x00;
	requestB[len++] = 0x03;
	requestB[len++] = strlen(host);
	memcpy(requestB + len, host, strlen(host));
	len += strlen(host);
	int16 portB = htons(port);
	memcpy(requestB + len, &portB, 2);
	len += 2;  

	// DEBUG
	printf("Request bytes: ");
	for(int i=0;i<len;i++){
		printf("%02X ", (unsigned char)requestB[i]);
	}
	printf("\n");
	// END DEBUG

	if(send(s,requestB,len,0) < 0){
		perror("[!] Fail at sending");
		return -1;
	}
	printf("[-] request have been sent.\n");

	// Receive response
	int8 respBuffer[512];
	int bytesRecv = recv(s,respBuffer,512,0);
	if(bytesRecv<4){
		fprintf(stderr, "[!] request failed: incomplete response header\n");
		return -1;
	}

	// DEBUG
	printf("Response bytes: ");
	for (int i = 0; i < bytesRecv; i++) {
		printf("%02X ", (unsigned char)respBuffer[i]);
	}
	printf("\n");
	// END DEBUG



	int8 ver = respBuffer[0];
	int8 rep = respBuffer[1];
	int8 atyp = respBuffer[3];

	if(rep != 0x00){
		fprintf(stderr, "[-] Request failed \n	SOCKS5 request results:\n"
		"	[] 0x01: General SOCKS server failure\n"
    	"	[] 0x02: Connection not allowed by ruleset\n"
    	"	[] 0x03: Network unreachable\n"
		"	[] 0x04: Host unreachable\n"
    	"	[] 0x05: Connection refused\n"
    	"	[] 0x06: TTL expired\n"
    	"	[] 0x07: Command not supported\n"
    	"	[] 0x08: Address type not supported\n"
    	"	[] 0x09-0xFF: Unassigned\n"
    	"[->] Reply returned: 0x%02X\n",
    	rep);
		return -1;
	}
	printf("[-] Request successful.\n");
	return 0;

}

int create_HTTP_request(int choice,char route[100]){
	char HttpMethod[10];
	if(choice==1)
		strcpy(HttpMethod,"HEAD");
	else
		strcpy(HttpMethod,"GET");
	snprintf(req, sizeof req,
         "%s /%s HTTP/1.1\r\n"
         "Host: %s\r\n"
         "User-Agent: toralizer/1.0\r\n"
         "Connection: close\r\n"
         "\r\n",
         HttpMethod,route,host);

	tosend = strlen(req);
	sent_total = 0;
}

void HTTP_request(){
	// receive until remote closes connection 
	char buf[4096];
	int n;
	if(port==80){
		while (sent_total < (ssize_t)tosend) {
			n = send(s, req + sent_total, tosend - sent_total, 0);
			if (n <= 0) { break; }
			sent_total += n;
		}

		while ((n = recv(s, buf, sizeof buf - 1, 0)) > 0) {
			buf[n] = '\0';
			fputs(buf, stdout);
		}
	}
	else{
		while (sent_total < (ssize_t)tosend) {
			n = SSL_write(ssl, req + sent_total, tosend - sent_total);
			if (n <= 0) {
				int err = SSL_get_error(ssl, n);
				fprintf(stderr, "SSL write error: %d\n", err);
				break;
			}
			sent_total += n;
		}

		while ((n = SSL_read(ssl, buf, sizeof buf - 1)) > 0) {
			buf[n] = '\0';
			fputs(buf, stdout);
		}
	}
}
