#ifndef _COMM_MBEDTLS_H_
#define _COMM_MBEDTLS_H_

#include "comm.h"

#if VS_TLS_OPENSSL==0

//libev
#include "vs_libev.h"

#include "pk.h"
#include "x509_crt.h"
#include "entropy.h"
#include "ctr_drbg.h"
#include "net_sockets.h"

#include "communication.h"

struct vs_mbedtls_context
{
	mbedtls_net_context net_ctx;
	mbedtls_ssl_context ssl_ctx;
	//mbedtls_ssl_context *ssl_ctx_arr;
	//mbedtls_net_context *net_ctx_arr;
	mbedtls_ssl_config ssl_cfg;
	mbedtls_ctr_drbg_context drbg_ctx;
	mbedtls_entropy_context etpy_ctx;
	mbedtls_x509_crt x509_ca_crt;
	mbedtls_x509_crt x509_cert_crt;
	mbedtls_pk_context pkey;
};

struct vs_mbedtls_agent_client_ctx {
	//active: client send msg
	char active;
	//unique id
	struct dev_unique_id dev_uid;	
	uint64_t timestamp;
	mbedtls_ssl_context ssl_ctx;
	mbedtls_net_context net_ctx;
};

static mbedtls_x509_crt_profile x509_crt_profile =
{
	MBEDTLS_X509_ID_FLAG( MBEDTLS_MD_SHA1 ) |
	MBEDTLS_X509_ID_FLAG( MBEDTLS_MD_SHA224 ) |
	MBEDTLS_X509_ID_FLAG( MBEDTLS_MD_SHA256 ) |
	MBEDTLS_X509_ID_FLAG( MBEDTLS_MD_SHA384 ) |
	MBEDTLS_X509_ID_FLAG( MBEDTLS_MD_SHA512 ),
	0xFFFFFFF, /* Any PK alg    */
	0xFFFFFFF, /* Any curve     */
	2048,      /* 密钥长度为2048 */
};

static int mbedtls_ssl_sig_hashes[] =
{
	MBEDTLS_MD_SHA512,
	MBEDTLS_MD_SHA384,
	MBEDTLS_MD_SHA256,
	MBEDTLS_MD_SHA224,
	MBEDTLS_MD_SHA1,
	MBEDTLS_MD_NONE
};

void vs_mbedtls_connect(EV_P_ ev_timer *w, int revents);
int vs_mbedtls_init(struct vs_tls *tls);
void vs_mbedtls_close_sk(void);

void vs_mbedtls_rcv(struct ev_loop *loop, struct ev_io *io, int revents);
void vs_mbedtls_send(EV_P_ ev_timer *w, int revents);

int vs_mbedtls_send_fin(const unsigned char *data, size_t data_len); 
char vs_mbedtls_sock_stat(void);

void vs_mbedtls_server_rcv(EV_P_ ev_timer *w, int revents);
void vs_mbedtls_agent_client_timeout(EV_P_ ev_timer *w, int revents);

#endif //VS_TLS_OPENSSL

#endif
