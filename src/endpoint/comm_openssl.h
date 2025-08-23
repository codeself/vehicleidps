#ifndef _COMM_OPENSSL_H_
#define _COMM_OPENSSL_H_

#include "comm.h"

#if VS_TLS_OPENSSL

//libev
#include "vs_libev.h"
#include "communication.h"

void vs_openssl_connect(EV_P_ ev_timer *w, int revents);
int vs_openssl_init(struct vs_tls *tls);
void vs_openssl_close_sk(void);

void vs_openssl_rcv(struct ev_loop *loop, struct ev_io *io, int revents);
void vs_openssl_send(EV_P_ ev_timer *w, int revents);

int vs_openssl_send_fin(const unsigned char *data, size_t data_len); 
char vs_openssl_sock_stat(void);

void vs_openssl_server_rcv(EV_P_ ev_timer *w, int revents);

void vs_openssl_agent_client_timeout(EV_P_ ev_timer *w, int revents);

#endif	//VS_TLS_OPENSSL
#endif
