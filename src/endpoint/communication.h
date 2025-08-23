#ifndef _COMMUNICATION_H_
#define _COMMUNICATION_H_

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sys/epoll.h>

//libev
#include "vs_libev.h"
#include "dev_unique_id.h"

#include "linklist.h"
#include "hashtable.h"

#include "cfg_parse.h"

struct vs_tls {
	uint8_t sock_type;
	int fd;
	void *priv;
	uint8_t *rcv_buffer;
	int rcv_buffer_size;
	int rcv_len;
	uint8_t *send_buffer;
	int send_buffer_size;
	int send_len;
	unsigned char *compress_mem;
	unsigned long compress_mem_size;
	pthread_mutex_t mutex;

	//client
	int (*init)(struct vs_tls *tls);
	void (*connect)(EV_P_ ev_timer *w, int revents);
	void (*rcv)(struct ev_loop *loop, struct ev_io *io, int revents);
	void (*send)(EV_P_ ev_timer *w, int revents);
	void (*close)(void);

	//server
	void (*srcv)(EV_P_ ev_timer *w, int revents);
	//for offline event
	char (*sk_state)(void);
	int (*send_direct)(const unsigned char *data, size_t data_len);

	//server
	void (*agent_client_timeout)(EV_P_ ev_timer *w, int revents);	
};

struct vs_socket {
	struct vs_tls client;
	struct vs_tls server;
};

//sk agent for: The ECU cannot be connected directly to the SOC
struct vs_sk_agent_client {
	int sk_fd;

	//unique id. VIN
	struct dev_unique_id dev_uid;	

	uint64_t timestamp;
};

#define VS_AGENT_TIMEOUT_SCAN_MAX		128

struct vs_sk_agent {
	int listen_fd;

	int epoll_fd;
	//+1 for listen_fd
	struct epoll_event ep_ev[INTERNAL_CLIENT_MAX + 1];

	pthread_mutex_t mutex;

	linked_list_t *list_client_accepted;
	hashtable_t *ht_client;
};

struct vs_socket* vs_communication_get_sk();
char* vs_pki_builtin_data(const char *str, int *data_len);
void vs_communication_client_rcv_ev_io_start();
void vs_communication_client_rcv_ev_io_stop();
char vs_msg_is_response(uint8_t cmd);

char communication_sock_stat();
int communication_client_send_direct(const unsigned char *data, size_t data_len); 
int communication_init();

int communication_compress(unsigned char *out, unsigned long *comp_len,
							const unsigned char *src, unsigned long src_len);

void vs_send_bytes_add(int bytes);

#endif
