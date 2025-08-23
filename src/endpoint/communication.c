#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#include "comm.h"
#include "cmdtag.h"
#include "cfg_parse.h"
#include "communication.h"

#include "vs_log.h"
#include "vs_base.h"
#include "crypto_engine.h"

#include "comm_mbedtls.h"
#include "comm_openssl.h"
#include "data_process.h"

#include "zlib.h"

static struct vs_socket vs_sk;

#define VS_SEND_BYTES_ARR_SIZE		10
static unsigned int statistics_send_bytes = 0;
static unsigned char statistics_send_bytes_arr[4 * VS_SEND_BYTES_ARR_SIZE] = {0};

static struct ev_loop *tls_loop = NULL;
static ev_timer connect_server_timer;
static ev_timer send_msg2server_timer;
static ev_timer iserver_timer;
static ev_timer agent_client_timeout_check;
static ev_timer statistics_send_bytes_timer;
static struct ev_io rcv_msg_watcher;

static void vs_send_statistics_bytes()
{
	struct vs_msg_tl *tl = NULL;
	uint8_t audit_data[128] = {0};

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_NUM_BYTES_USED;

	*(uint16_t *)(tl->len) = htons(sizeof(statistics_send_bytes_arr));

	memcpy((void *)(&audit_data[sizeof(struct vs_msg_tl)]),
			(const void *)statistics_send_bytes_arr,
			sizeof(statistics_send_bytes_arr));

	send_process(AUDIT_CMD, (char *)audit_data,
					(sizeof(struct vs_msg_tl) + sizeof(statistics_send_bytes_arr)), 0);
}

static void vs_statistics_send_bytes(EV_P_ ev_timer *w, int revents)
{
	static unsigned char check_times = 0;
		
	if (check_times < VS_SEND_BYTES_ARR_SIZE) {
		*(unsigned int *)(&statistics_send_bytes_arr[check_times*4]) = 
			htonl(__sync_fetch_and_add(&statistics_send_bytes, 0));
	
		__sync_lock_test_and_set(&statistics_send_bytes, 0);
		
		if (check_times == (VS_SEND_BYTES_ARR_SIZE - 1)) {
			vs_send_statistics_bytes();
			check_times = 0;
		} else {
			check_times++;
		}
	} else {
		check_times = 0;
		__sync_lock_test_and_set(&statistics_send_bytes, 0);
	}	
}

void vs_send_bytes_add(int bytes)
{
	int total_bytes = 0;

	/* 54: eth(14 bytes) + ip(20 bytes) + tcp(20 bytes) */
	total_bytes = bytes + 54;
	if (bytes > 0)
		__sync_add_and_fetch(&statistics_send_bytes, total_bytes);
}

char* vs_pki_builtin_data(const char *str, int *data_len)
{
	size_t base64str_len = 0;
	char *out = NULL;
	char *cipher = NULL;
	int cipher_len = 0;
	struct crypto_para cytp;
	struct crypto_engine cyte;

	if (NULL == str || NULL == data_len)
		return NULL;

	base64str_len = strlen(str);
	cipher = malloc(base64str_len);
	if (NULL == cipher)
		return NULL;

	memset(cipher, 0, base64str_len);
	cipher_len = vs_base64_decode((const unsigned char *)str,
									(unsigned int)base64str_len,
									(unsigned char *)cipher,
									(unsigned int)base64str_len);

	if (cipher_len <= 0) {
		memset(cipher, 0, base64str_len);
		free(cipher);
		return NULL;
	}

	//mbedtls parse cert, must +1
	out = malloc(cipher_len + 1);
	if (NULL == out) {
		memset(cipher, 0, base64str_len);
		free(cipher);
		return NULL;
	}

	memset(out, 0, (cipher_len + 1));

	memset(&cytp, 0, sizeof(struct crypto_para));
	cytp.type = CRYPTO_WHITEBOX;
	cytp.op = OP_DECRYPT;
	cytp.alg = ALG_AES;
	cytp.mode = ALG_MODE_CTR;
	cytp.line_size = 48;

	cyte.para = &cytp;
	if (crypto_engine_init(&cyte)) {
	    free(cipher);
	    free(out);
	    return NULL;
	}

	if (cyte.update(&cyte, cipher, cipher_len, out, cipher_len)) {
	     free(cipher);
	     free(out);
	     return NULL;
	}
    
	memset(cipher, 0, base64str_len);
	free(cipher);

	memset(&cytp, 0, sizeof(struct crypto_para));

	*data_len = cipher_len + 1;

	return out;
}

void vs_communication_client_rcv_ev_io_start()
{
	ev_io_init(&rcv_msg_watcher, vs_sk.client.rcv, vs_sk.client.fd, EV_READ);
	ev_io_start(tls_loop, &rcv_msg_watcher);
}

void vs_communication_client_rcv_ev_io_stop()
{
	ev_io_stop(tls_loop, &rcv_msg_watcher);
}

int vs_communication_create_task()
{
	int ret = 0;

	tls_loop = vs_libev_get_loop();
	if (NULL == tls_loop)
		return VS_ERR;

	ev_timer_init(&connect_server_timer, vs_sk.client.connect, 0.0, 3.0);
	ev_timer_start(tls_loop, &connect_server_timer);

	ev_timer_init(&send_msg2server_timer, vs_sk.client.send, 3.0, 0.05);
	ev_timer_start(tls_loop, &send_msg2server_timer);

	ev_timer_init(&statistics_send_bytes_timer, vs_statistics_send_bytes, 60.0, 60.0);
	ev_timer_start(tls_loop, &statistics_send_bytes_timer);

	if (SOCK_TYPE_ECLIENT_ISERVER == vs_sk.server.sock_type) {
		ev_timer_init(&iserver_timer, vs_sk.server.srcv, 0.0, 0.05);
		ev_timer_start(tls_loop, &iserver_timer);

		ev_timer_init(&agent_client_timeout_check, vs_sk.server.agent_client_timeout, 5.0, 10);
		ev_timer_start(tls_loop, &agent_client_timeout_check);
	}

	return VS_OK;
}

int communication_client_send_direct(const unsigned char *data, size_t data_len)
{
	return vs_sk.client.send_direct(data, data_len);
}

char communication_sock_stat()
{
	return vs_sk.client.sk_state();
}

struct vs_socket* vs_communication_get_sk()
{
	return &vs_sk;
}

void communication_close_sk()
{
	vs_sk.client.close();
}

/*
 * 1、Reduce the size of data sent to the cloud
 * 2、The cloud does not send much data to the endpoint. data is not compressed.
 * 3、compression and decompression, endpoint require a large cpu%.
 *    Only data sent to the cloud is compressed. Data received is not compressed.
 * 4、In the 10x compression ratio, a large memory needs to be allocated for decompression. 
 *
 *
 * out: compressed data. mem size > comp_len. eg: src_len + 128
 * comp_len: compressed data len
 * src_len + 128 < VS_SK_RCV_MAX_LEN(struct vs_tls *p->compress_mem);
*/
int communication_compress(unsigned char *out, unsigned long *comp_len,
							const unsigned char *src, unsigned long src_len)
{
    int err;

	if (NULL == out
		|| NULL == comp_len
		|| NULL == src
		|| 0 == src_len)
		return VS_ERR;

    err = compress(out, comp_len, src, src_len);

	if (err != Z_OK)
		return VS_ERR;

	return VS_OK;
}

int communication_init()
{
	struct vs_ep_cfg *ep_cfg = NULL;

	ep_cfg = vs_ep_cfg_get();
	if (NULL == ep_cfg)
		return VS_ERR;

	vs_log(VS_LOG_ALERT, "[%s, %d]%s\n",
			__func__, __LINE__, "start init");

#if VS_TLS_OPENSSL
	vs_sk.client.init = vs_openssl_init;
	vs_sk.client.connect = vs_openssl_connect;
	vs_sk.client.rcv = vs_openssl_rcv;
	vs_sk.client.send = vs_openssl_send;
	vs_sk.client.priv = NULL;
	vs_sk.client.close = vs_openssl_close_sk;
	//for offline event	
	vs_sk.client.sk_state = vs_openssl_sock_stat;
	vs_sk.client.send_direct = vs_openssl_send_fin;
	
	vs_sk.server.init = vs_openssl_init;
	vs_sk.server.srcv = vs_openssl_server_rcv;
	vs_sk.server.agent_client_timeout = vs_openssl_agent_client_timeout;
#else
	vs_sk.client.init = vs_mbedtls_init;
	vs_sk.client.connect = vs_mbedtls_connect;
	vs_sk.client.rcv = vs_mbedtls_rcv;
	vs_sk.client.send = vs_mbedtls_send;
	vs_sk.client.priv = NULL;
	vs_sk.client.close = vs_mbedtls_close_sk;
	//for offline event	
	vs_sk.client.sk_state = vs_mbedtls_sock_stat;
	vs_sk.client.send_direct = vs_mbedtls_send_fin;

	vs_sk.server.init = vs_mbedtls_init;
	vs_sk.server.srcv = vs_mbedtls_server_rcv;
	vs_sk.server.agent_client_timeout = vs_mbedtls_agent_client_timeout;
#endif

	if (SOCK_TYPE_ECLIENT_ISERVER == ep_cfg->sock_type)
		vs_sk.client.sock_type = SOCK_TYPE_ECLIENT;
	else
		vs_sk.client.sock_type = SOCK_TYPE_ICLIENT;
 
	if (VS_OK != vs_sk.client.init(&(vs_sk.client))) {
		vs_log(VS_LOG_ALERT, "[%s, %d] socket init fail!\n",
						__func__, __LINE__);
		return VS_ERR;
	}

	vs_sk.server.sock_type = ep_cfg->sock_type;

	if (SOCK_TYPE_ECLIENT_ISERVER == vs_sk.server.sock_type) {
		
		if (VS_OK != vs_sk.server.init(&(vs_sk.server))) {
			vs_log(VS_LOG_ALERT, "[%s, %d] server socket init fail!\n",
							__func__, __LINE__);
			return VS_ERR;
		}
	}

	if (VS_OK != vs_communication_create_task()) {
		vs_log(VS_LOG_ALERT, "[%s, %d] communication create task fail!\n",
						__func__, __LINE__);
		return VS_ERR;
	}

	return VS_OK;	
}
