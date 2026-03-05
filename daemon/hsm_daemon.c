#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#include <errno.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <signal.h>

#include <oqs/oqs.h>

#define MAX_HANDLE 255
#define PACKET_VERSION 1
#define PORT 8888

/* data must fit:
 * - sign response: sizeof(size_t) + signature
 * - verify request: 2*sizeof(size_t) + message + signature
 */
#define PACKET_DATA_SIZE (2 * sizeof(size_t) + OQS_SIG_ml_dsa_44_length_signature + 1024)

// Operation codes
#define OP_KEYGEN 1
#define OP_SIGN 2
#define OP_VERIFY 3
#define OP_SUCCESS 0
#define OP_ERROR 255

size_t count = 0;
OQS_SIG *sig = NULL;

typedef struct __attribute__((packed)){
	uint8_t version;
	uint8_t code;
	uint8_t handle;
	char data[PACKET_DATA_SIZE];
}packet;

typedef struct{
	uint8_t handle;
	uint8_t *public_key;
	uint8_t *secret_key;
}internal_key;

typedef struct{
	internal_key items[255];
}internal_keys;

internal_key *find_handle(internal_keys *haystack, uint8_t needle){

	if(needle <= count && haystack != NULL){
		return &haystack->items[needle];
	}
	else{
		fprintf(stderr, "ERROR: Handle is not valid\n");
		return NULL;
	}
}

int append_key(internal_keys *keys, uint8_t handle, uint8_t *public_key, uint8_t *secret_key){
	if(handle > MAX_HANDLE){
		fprintf(stderr, "ERROR: only 256 key pairs are allowed\n");
		return -1;
	}

	if(keys == NULL || public_key == NULL || secret_key == NULL){
		fprintf(stderr, "ERROR: Invalid parameters to append_key\n");
		return -1;
	}

	//maybe check if key is sequential (handle == count+1)??

	count = handle;
	keys->items[count].handle = handle;
	keys->items[count].public_key = public_key;
	keys->items[count].secret_key = secret_key;
	return 0;
}

//this daemon should perform key-gen, sign and verify 

int keygen(internal_keys *keys, uint8_t *out_handle){

	if(keys == NULL || out_handle == NULL){
		fprintf(stderr, "ERROR: Invalid parameters to keygen\n");
		return -1;
	}

	if(sig == NULL){
		fprintf(stderr, "ERROR: OQS_SIG not initialized\n");
		return -1;
	}

	uint8_t *public_key = malloc(OQS_SIG_ml_dsa_44_length_public_key);
	uint8_t *secret_key = malloc(OQS_SIG_ml_dsa_44_length_secret_key);
	if(public_key == NULL || secret_key == NULL){
		fprintf(stderr, "ERROR: Malloc for public and secret key failed\n");
		return -1;
	}

	OQS_STATUS rc = OQS_SIG_keypair(sig, public_key, secret_key);
	if(rc != OQS_SUCCESS){
		fprintf(stderr, "ERROR: OQS_SIG_Keypair failed\n");
		free(public_key);
		free(secret_key);
		return -1;
	}

	uint8_t handle = count + 1;
	if(append_key(keys, handle, public_key, secret_key) != 0){
		free(public_key);
		free(secret_key);
		return -1;
	}

	*out_handle = handle;
	return 0;
}

int sign(internal_keys *keys, uint8_t handle, uint8_t *message, size_t message_len, 
         uint8_t *signature_out, size_t *signature_len_out){
	
	if(keys == NULL || message == NULL || signature_out == NULL || signature_len_out == NULL){
		fprintf(stderr, "ERROR: Invalid parameters to sign\n");
		return -1;
	}

	if(sig == NULL){
		fprintf(stderr, "ERROR: OQS_SIG not initialized\n");
		return -1;
	}

	if(handle > count){
		fprintf(stderr, "ERROR: Invalid Handle\n");
		return -1;
	}

	uint8_t *secret_key = keys->items[handle].secret_key;
	if(secret_key == NULL){
		fprintf(stderr, "ERROR: Secret key is NULL\n");
		return -1;
	}

	size_t max_signature_len = OQS_SIG_ml_dsa_44_length_signature;
	if(*signature_len_out < max_signature_len){
		fprintf(stderr, "ERROR: Output buffer too small\n");
		return -1;
	}

	size_t signature_len = max_signature_len;
	OQS_STATUS rc = OQS_SIG_sign(sig, signature_out, &signature_len, message, message_len, secret_key);

	if (rc != OQS_SUCCESS) {
		fprintf(stderr, "ERROR: OQS_SIG_sign failed!\n");
		return -1;
	}

	*signature_len_out = signature_len;
	return 0;
}

int verify(internal_keys *keys, uint8_t *message, size_t message_len, uint8_t *signature, size_t signature_len, uint8_t handle){

	if(keys == NULL || message == NULL || signature == NULL){
		fprintf(stderr, "ERROR: Invalid parameters to verify\n");
		return -1;
	}

	if(sig == NULL){
		fprintf(stderr, "ERROR: OQS_SIG not initialized\n");
		return -1;
	}

	if(handle > count){
		fprintf(stderr, "ERROR: Invalid handle\n");
		return -1;
	}

	uint8_t *public_key = keys->items[handle].public_key;
	if(public_key == NULL){
		fprintf(stderr, "ERROR: Public key is NULL\n");
		return -1;
	}

	OQS_STATUS rc = OQS_SIG_verify(sig, message, message_len, signature, signature_len, public_key);

	if (rc != OQS_SUCCESS) {
		// Verification failed - signature is invalid
		return 0;
	}

	return 1; // Verification succeeded
}

// Initialize OQS signature scheme
int init_oqs(void){
	sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
	if(sig == NULL){
		fprintf(stderr, "ERROR: Failed to initialize OQS_SIG_ml_dsa_44\n");
		return -1;
	}
	return 0;
}

// Cleanup OQS signature scheme
void cleanup_oqs(void){
	if(sig != NULL){
		OQS_SIG_free(sig);
		sig = NULL;
	}
}

// Send a packet over TCP socket (send full buffer; handle short writes)
int send_packet(int sockfd, packet *pkt){
	size_t total = sizeof(packet);
	const unsigned char *buf = (const unsigned char *)pkt;
	while (total > 0) {
		ssize_t sent = send(sockfd, buf, total, 0);
		if (sent <= 0) {
			fprintf(stderr, "ERROR: Failed to send packet: %s\n", strerror(errno));
			return -1;
		}
		total -= (size_t)sent;
		buf += (size_t)sent;
	}
	return 0;
}

// Receive a packet from TCP socket (receive full buffer; handle short reads)
int recv_packet(int sockfd, packet *pkt){
	size_t total = sizeof(packet);
	unsigned char *buf = (unsigned char *)pkt;
	while (total > 0) {
		ssize_t received = recv(sockfd, buf, total, 0);
		if (received == 0) {
			fprintf(stderr, "Client disconnected\n");
			return -1;
		}
		if (received < 0) {
			fprintf(stderr, "ERROR: Failed to receive packet: %s\n", strerror(errno));
			return -1;
		}
		total -= (size_t)received;
		buf += (size_t)received;
	}
	return 0;
}

// Handle key generation request
void handle_keygen(int sockfd, internal_keys *keys, packet *req){
	packet resp;
	memset(&resp, 0, sizeof(packet));
	resp.version = PACKET_VERSION;
	resp.code = OP_KEYGEN;

	uint8_t handle;
	if(keygen(keys, &handle) == 0){
		resp.handle = OP_SUCCESS;
		// Store handle in data field (first byte)
		resp.data[0] = handle;
		fprintf(stderr, "[daemon] keygen -> handle=%u (count=%zu)\n", (unsigned)handle, (size_t)count);
	} else {
		resp.handle = OP_ERROR;
	}

	if(send_packet(sockfd, &resp) != 0){
		fprintf(stderr, "ERROR: Failed to send keygen response\n");
	}
}

// Handle sign request
void handle_sign(int sockfd, internal_keys *keys, packet *req){
	packet resp;
	memset(&resp, 0, sizeof(packet));
	resp.version = PACKET_VERSION;
	resp.code = OP_SIGN;
	resp.handle = req->handle;

	// Extract message length from data (first 4 bytes as size_t)
	size_t message_len;
	memcpy(&message_len, req->data, sizeof(size_t));
	
	fprintf(stderr, "[daemon] sign: handle=%u message_len=%zu ", (unsigned)req->handle, message_len);
	if(message_len > 0){
		uint8_t *msg = (uint8_t *)req->data + sizeof(size_t);
		if(message_len <= 32){
			fprintf(stderr, "message_hex=");
			for(size_t i = 0; i < message_len; i++)
				fprintf(stderr, "%02x", (unsigned)msg[i]);
		} else
			fprintf(stderr, "message_hex=(%zu bytes, first 32) ", message_len);
	}
	fprintf(stderr, "\n");

	// Validate message length fits in packet
	if(message_len + sizeof(size_t) > sizeof(req->data)){
		resp.handle = OP_ERROR;
		fprintf(stderr, "ERROR: Message too large\n");
	} else {
		uint8_t *message = (uint8_t *)req->data + sizeof(size_t);
		// Reserve space for signature length at the start of resp.data
		uint8_t *signature_buf = (uint8_t *)resp.data + sizeof(size_t);
		size_t signature_buf_len = sizeof(resp.data) - sizeof(size_t);
		
		if(sign(keys, req->handle, message, message_len, 
		        signature_buf, &signature_buf_len) == 0){
			resp.handle = OP_SUCCESS;
			size_t signature_len = signature_buf_len;
			// Store signature length in first bytes of data
			memcpy(resp.data, &signature_len, sizeof(size_t));
			fprintf(stderr, "[daemon] sign -> success sig_len=%zu\n", signature_len);
		} else {
			resp.handle = OP_ERROR;
		}
	}

	if(send_packet(sockfd, &resp) != 0){
		fprintf(stderr, "ERROR: Failed to send sign response\n");
	}
}

// Handle verify request
void handle_verify(int sockfd, internal_keys *keys, packet *req){
	packet resp;
	memset(&resp, 0, sizeof(packet));
	resp.version = PACKET_VERSION;
	resp.code = OP_VERIFY;
	resp.handle = req->handle;

	// Extract message length and signature length from data (fixed uint32_t for wire compatibility)
	uint32_t msg_len_u32, sig_len_u32;
	size_t offset = 0;
	memcpy(&msg_len_u32, req->data + offset, sizeof(uint32_t));
	offset += sizeof(uint32_t);
	memcpy(&sig_len_u32, req->data + offset, sizeof(uint32_t));
	offset += sizeof(uint32_t);
	size_t message_len = (size_t)msg_len_u32;
	size_t signature_len = (size_t)sig_len_u32;

	fprintf(stderr, "[daemon] verify: handle=%u parsed message_len=%zu signature_len=%zu ",
		(unsigned)req->handle, message_len, signature_len);
	if(message_len > 0 && message_len <= 32){
		fprintf(stderr, "message_hex=");
		for(size_t i = 0; i < message_len; i++)
			fprintf(stderr, "%02x", (unsigned)((uint8_t *)req->data + offset)[i]);
	} else if(message_len > 32)
		fprintf(stderr, "message_hex=(%zu bytes) ", message_len);
	fprintf(stderr, " sig_first4=");
	if(signature_len >= 4){
		uint8_t *sig = (uint8_t *)req->data + offset + message_len;
		fprintf(stderr, "%02x%02x%02x%02x", sig[0], sig[1], sig[2], sig[3]);
	} else
		fprintf(stderr, "(len<4)");
	fprintf(stderr, "\n");

	// Validate that message and signature fit in packet
	if(offset + message_len + signature_len > sizeof(req->data)){
		resp.handle = OP_ERROR;
		fprintf(stderr, "ERROR: Message or signature too large\n");
	} else {
		uint8_t *message = (uint8_t *)req->data + offset;
		uint8_t *signature = (uint8_t *)req->data + offset + message_len;

		int result = verify(keys, message, message_len, signature, signature_len, req->handle);
		fprintf(stderr, "[daemon] verify OQS result=%d (1=ok 0=invalid -1=err)\n", result);
		if(result == 1){
			resp.handle = OP_SUCCESS;
			resp.data[0] = 1; // Verification succeeded
		} else if(result == 0){
			resp.handle = OP_SUCCESS;
			resp.data[0] = 0; // Verification failed (invalid signature)
		} else {
			resp.handle = OP_ERROR; // Error occurred
		}
	}

	if(send_packet(sockfd, &resp) != 0){
		fprintf(stderr, "ERROR: Failed to send verify response\n");
	}
}

// Handle client connection
void handle_client(int sockfd, internal_keys *keys){
	packet req;

	while(1){
		if(recv_packet(sockfd, &req) != 0){
			break;
		}

		// Validate packet version
		if(req.version != PACKET_VERSION){
			fprintf(stderr, "ERROR: Invalid packet version: %d\n", req.version);
			break;
		}

		// Handle request based on operation code
		switch(req.code){
			case OP_KEYGEN:
				handle_keygen(sockfd, keys, &req);
				break;
			case OP_SIGN:
				handle_sign(sockfd, keys, &req);
				break;
			case OP_VERIFY:
				handle_verify(sockfd, keys, &req);
				break;
			default:
				fprintf(stderr, "ERROR: Unknown operation code: %d\n", req.code);
				break;
		}
	}

	close(sockfd);
}

// Signal handler for graceful shutdown
volatile sig_atomic_t running = 1;
void signal_handler(int sig_num){
	(void)sig_num;
	running = 0;
}

int main(){
	int server_fd, client_fd;
	struct sockaddr_in server_addr, client_addr;
	socklen_t client_len = sizeof(client_addr);
	internal_keys keys;
	
	memset(&keys, 0, sizeof(internal_keys));

	// Initialize OQS
	if(init_oqs() != 0){
		fprintf(stderr, "ERROR: Failed to initialize OQS\n");
		return 1;
	}

	// Set up signal handler
	signal(SIGINT, signal_handler);
	signal(SIGTERM, signal_handler);

	// Create socket
	server_fd = socket(AF_INET, SOCK_STREAM, 0);
	if(server_fd < 0){
		fprintf(stderr, "ERROR: Failed to create socket: %s\n", strerror(errno));
		cleanup_oqs();
		return 1;
	}

	// Set socket options
	int opt = 1;
	if(setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0){
		fprintf(stderr, "ERROR: Failed to set socket options: %s\n", strerror(errno));
		close(server_fd);
		cleanup_oqs();
		return 1;
	}

	// Bind socket
	memset(&server_addr, 0, sizeof(server_addr));
	server_addr.sin_family = AF_INET;
	server_addr.sin_addr.s_addr = INADDR_ANY;
	server_addr.sin_port = htons(PORT);

	if(bind(server_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0){
		fprintf(stderr, "ERROR: Failed to bind socket: %s\n", strerror(errno));
		close(server_fd);
		cleanup_oqs();
		return 1;
	}

	// Listen for connections
	if(listen(server_fd, 5) < 0){
		fprintf(stderr, "ERROR: Failed to listen: %s\n", strerror(errno));
		close(server_fd);
		cleanup_oqs();
		return 1;
	}

	printf("HSM Daemon listening on port %d\n", PORT);

	// Accept connections
	while(running){
		client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
		if(client_fd < 0){
			if(running){
				fprintf(stderr, "ERROR: Failed to accept connection: %s\n", strerror(errno));
			}
			continue;
		}

		printf("Client connected from %s:%d\n", 
		       inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));

		handle_client(client_fd, &keys);
		printf("Client disconnected\n");
	}

	// Cleanup
	close(server_fd);
	cleanup_oqs();
	
	// Free allocated keys
	for(size_t i = 0; i <= count; i++){
		if(keys.items[i].public_key != NULL){
			free(keys.items[i].public_key);
		}
		if(keys.items[i].secret_key != NULL){
			free(keys.items[i].secret_key);
		}
	}

	printf("HSM Daemon shutting down\n");
	return 0;
}


