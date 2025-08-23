#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <pthread.h>
#include <unistd.h>

#include "comm.h"

#if VS_TLS_OPENSSL==0

//mebtls
#include "net_sockets.h"
#include "crypto.h"
#include "ssl.h"

#include "cmdtag.h"
#include "vs_queue_mng.h"
#include "comm.h"
#include "vsbase.h"
#include "communication.h"
#include "comm_mbedtls.h"
#include "cfg_parse.h"
#include "epclientcert-builtin-data.h"
#include "epservercert-builtin-data.h"
#include "data_process.h"

static struct vs_mbedtls_context client_context;
static struct vs_mbedtls_context server_context;
static struct vs_socket *vs_sk = NULL;

static uint8_t send_data_compress = 0;

static struct vs_sk_agent sk_agent;

char vs_mbedtls_sock_stat(void)
{
	char flag = VS_OK;

	pthread_mutex_lock(&(vs_sk->client.mutex));
	if (client_context.net_ctx.fd <= 0
		|| (0 == mbedtls_ssl_is_handshake_over(&(client_context.ssl_ctx))))
		flag = VS_ERR;
    pthread_mutex_unlock(&(vs_sk->client.mutex));	

	return flag;
}

void vs_mbedtls_close_sk(void)
{
	pthread_mutex_lock(&(vs_sk->client.mutex));
	vs_communication_client_rcv_ev_io_stop();
	mbedtls_net_free(&(client_context.net_ctx));	
    pthread_mutex_unlock(&(vs_sk->client.mutex));
}

int vs_mbedtls_send_fin(const unsigned char *data, size_t data_len) 
{
	int ret = 0;	
	unsigned long compress_data_len = 0;

	if (NULL == data)
		return ret;

	pthread_mutex_lock(&(vs_sk->client.mutex));
	
	if (0 == mbedtls_ssl_is_handshake_over(&(client_context.ssl_ctx))
		|| client_context.net_ctx.fd <= 0) {
		pthread_mutex_unlock(&(vs_sk->client.mutex));
        return -1;
	}

	if (send_data_compress) {
		if (NULL == vs_sk->client.compress_mem) {
			pthread_mutex_unlock(&(vs_sk->client.mutex));
			return -1;
		}

		compress_data_len = vs_sk->client.compress_mem_size;
		if (communication_compress(vs_sk->client.compress_mem, &compress_data_len, data, (unsigned long)data_len)) {
			pthread_mutex_unlock(&(vs_sk->client.mutex));
			return -1;
		}

		ret = mbedtls_ssl_write(&(client_context.ssl_ctx), vs_sk->client.compress_mem, compress_data_len);
	} else {
		ret = mbedtls_ssl_write(&(client_context.ssl_ctx), data, data_len);
	}

	pthread_mutex_unlock(&(vs_sk->client.mutex));

	return ret;	
}

extern char vs_offline_event_save_data(char *data, size_t data_len);
static void vs_mbedtls_send_do(char pri)
{
	int ret = 0;
	char *data = NULL;
	queue_t *q = NULL;
	unsigned short data_len = 0;
	char *msg_head = NULL;

	q = vs_queue_get(pri);
 	if (NULL == q)
		return;

	data = (char *)queue_pop_left(q);
	if (NULL == data)
		return;
	
	data_len = *((short *)data);

	ret = vs_mbedtls_send_fin((const unsigned char *)(data+sizeof(short)), data_len);
	if (ret > 0) {
		//send success, free data
		vs_send_bytes_add(ret);
		
		memset(data, 0, (data_len + sizeof(short)));
		free(data);
		data = NULL;
	} else {
		//send fail. enqueue data.
		msg_head = data + sizeof(unsigned short);
		if (HEARTBEAT_CMD != ((struct vs_msg_head *)msg_head)->cmd) {
			vs_offline_event_save_data(data, (data_len + sizeof(short)));
		} else {
			memset(data, 0, (data_len + sizeof(short)));
			free(data);
		}

		vs_mbedtls_close_sk();
	}
}

void vs_mbedtls_send(EV_P_ ev_timer *w, int revents)
{
    unsigned char i = 0;
    unsigned char j = 0;
    unsigned char num = 0;

	for (i = 0; i < VS_QUEUE_PRI_END; i++) {
		
		if (i == VS_QUEUE_PRI_H)
			num = MSG_SEND_NUM_PRI_H;
		else if (i == VS_QUEUE_PRI_M)
			num = MSG_SEND_NUM_PRI_M;
		else if (i == VS_QUEUE_PRI_L)
			num = MSG_SEND_NUM_PRI_L;
		else 
			continue;

		for (j = 0; j < num; j++)
			vs_mbedtls_send_do(i);	
	}
}

void vs_mbedtls_rcv(struct ev_loop *loop, struct ev_io *io, int revents)
{
	int ret = 0;

    if (0 == mbedtls_ssl_is_handshake_over(&(client_context.ssl_ctx))
		|| client_context.net_ctx.fd <= 0)
        return;

	ret = mbedtls_ssl_read(&(client_context.ssl_ctx),
					vs_sk->client.rcv_buffer,
					vs_sk->client.rcv_buffer_size);
    if (ret == MBEDTLS_ERR_SSL_WANT_READ
        || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
        return;

    if (ret < 0) {
        pthread_mutex_lock(&(vs_sk->client.mutex));
		vs_communication_client_rcv_ev_io_stop();
        mbedtls_net_free(&(client_context.net_ctx));	
        pthread_mutex_unlock(&(vs_sk->client.mutex));
		return;	
    }

	rcv_process_entry(vs_sk->client.rcv_buffer, ret);
}

static int vs_mbedtls_connect_do()
{
	int ret = 0;
	char port[16] = {0};
	struct vs_ep_cfg *cfg = vs_ep_cfg_get();
	
	if (NULL == cfg)
		return VS_ERR;

	mbedtls_net_free(&(client_context.net_ctx));
	mbedtls_ssl_session_reset(&(client_context.ssl_ctx));
	snprintf(port, sizeof(port), "%ld", cfg->remote_port);

	if(mbedtls_net_connect(&(client_context.net_ctx),
							(const char *)(cfg->remote_addr),
							(const char *)port, MBEDTLS_NET_PROTO_TCP))
		return VS_ERR;

	mbedtls_ssl_set_bio(&(client_context.ssl_ctx),
					&(client_context.net_ctx),
					mbedtls_net_send,
					mbedtls_net_recv,
					mbedtls_net_recv_timeout);

    ret = mbedtls_net_set_nonblock(&(client_context.net_ctx));
	if (ret < 0)
		mbedtls_net_free(&(client_context.net_ctx));	

	ret = mbedtls_ssl_handshake(&(client_context.ssl_ctx));
	if (0 == ret) {
		vs_sk->client.fd = client_context.net_ctx.fd; 
		vs_communication_client_rcv_ev_io_start();
		return VS_OK;
	} else if (ret != MBEDTLS_ERR_SSL_WANT_READ
		&& ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
		mbedtls_net_free(&(client_context.net_ctx));	
		return VS_ERR;
	}	

	vs_sk->client.fd = client_context.net_ctx.fd; 
	vs_communication_client_rcv_ev_io_start();

	return VS_OK;	
}

void vs_mbedtls_connect(EV_P_ ev_timer *w, int revents)
{
	pthread_mutex_lock(&(vs_sk->client.mutex));	
    if (client_context.net_ctx.fd <= 0
		|| (0 == mbedtls_ssl_is_handshake_over(&(client_context.ssl_ctx))))
		vs_mbedtls_connect_do();
    pthread_mutex_unlock(&(vs_sk->client.mutex));	
}

static int vs_mbedtls_init_client(struct vs_tls *tls)
{
	int ret = 0;
    int content_len = 0;
    char *content = NULL;
	size_t client_cert_name_len = 0;
	struct vs_ep_cfg *cfg = vs_ep_cfg_get();
	struct vs_mbedtls_context *ctx = NULL;

	if (NULL == cfg || NULL == tls)
		return VS_ERR;

	ctx = &client_context;

	mbedtls_net_init(&(ctx->net_ctx));
	mbedtls_ssl_init(&(ctx->ssl_ctx));
	mbedtls_ssl_config_init(&(ctx->ssl_cfg));
	mbedtls_ctr_drbg_init(&(ctx->drbg_ctx));
	mbedtls_x509_crt_init(&(ctx->x509_ca_crt));
	mbedtls_x509_crt_init(&(ctx->x509_cert_crt));
	mbedtls_pk_init(&(ctx->pkey));
	mbedtls_entropy_init(&(ctx->etpy_ctx));

	/* 
	 * not called, ERROR: MBEDTLS_ERR_SSL_INTERNAL_ERROR(PSA_ERROR_BAD_STATE)
	 * psa_initialize_key_slots(): global_data.key_slots_initialized = 1;
	 * psa_generate_key_ext-->psa_start_key_creation-->psa_reserve_free_key_slot-->psa_get_key_slots_initialized 
	 */
	psa_crypto_init();

	content = vs_pki_builtin_data(ca_str, &content_len);
    if (NULL == content || content_len <= 0)
        return VS_ERR;
	ret = mbedtls_x509_crt_parse(&(ctx->x509_ca_crt),
					(const unsigned char *)(content),
					content_len);
	memset(content, 0, content_len);
    free(content);
	content_len = 0;
	if (ret)
		return VS_ERR;

    content = vs_pki_builtin_data(client_cert_str, &content_len);
    if (NULL == content || content_len <= 0)
        return VS_ERR;
	ret = mbedtls_x509_crt_parse(&(ctx->x509_cert_crt),
				(const unsigned char *)(content),
				content_len);
	memset(content, 0, content_len);
	free(content);
	content_len = 0;
	if (ret)
		return VS_ERR;
	
    content = vs_pki_builtin_data(client_xstr, &content_len);
    if (NULL == content || content_len <= 0)
        return VS_ERR;
	ret = mbedtls_pk_parse_key(&(ctx->pkey),
				(const unsigned char *)(content),
				content_len,
				NULL, 0,
				mbedtls_ctr_drbg_random, NULL);
	memset(content, 0, content_len);
	free(content);
	content_len = 0;
	if (ret)
		return VS_ERR;

	ret = mbedtls_ssl_conf_own_cert(&(ctx->ssl_cfg),
				&(ctx->x509_cert_crt),
				&(ctx->pkey));
	if (ret)
		return VS_ERR;

	ret = mbedtls_ctr_drbg_seed(&(ctx->drbg_ctx),
					mbedtls_entropy_func,
					&(ctx->etpy_ctx),
					(const unsigned char *)("mbedtls_clt"),
					strlen("mbedtls_clt"));
	if (ret)
		return VS_ERR;

	ret = mbedtls_ssl_config_defaults(&(ctx->ssl_cfg),
					MBEDTLS_SSL_IS_CLIENT,
					MBEDTLS_SSL_TRANSPORT_STREAM,
					MBEDTLS_SSL_PRESET_DEFAULT);
	if (ret)
		return VS_ERR;

	mbedtls_ssl_conf_cert_profile(&(ctx->ssl_cfg), &x509_crt_profile);
	mbedtls_ssl_conf_sig_hashes(&(ctx->ssl_cfg), mbedtls_ssl_sig_hashes);
	mbedtls_ssl_conf_authmode(&(ctx->ssl_cfg), MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_rng(&(ctx->ssl_cfg), mbedtls_ctr_drbg_random, &(ctx->drbg_ctx));
	mbedtls_ssl_conf_ca_chain(&(ctx->ssl_cfg), &(ctx->x509_ca_crt), NULL);
	//50 milliseconds
	//mbedtls_ssl_conf_read_timeout(&(ctx->ssl_cfg), 50);

	ret = mbedtls_ssl_setup(&(ctx->ssl_ctx), &(ctx->ssl_cfg));
	if (ret)
		return VS_ERR;

	//to do: set server host
	//ret = mbedtls_ssl_set_hostname(&(ctx->ssl_ctx), (const char *)("vs_tls"));
	//if (ret)
	//	return VS_ERR;

	return VS_OK;
}

static char vs_mbedtls_server_new_client(void)
{
	int ret = 0;
	struct timeval tv;
	int client_fd = -1;
	struct epoll_event ev;
	struct vs_mbedtls_context *ctx = NULL;
	struct vs_mbedtls_agent_client_ctx *agent_client_ctx = NULL;
	
	ctx = &server_context;

	client_fd = accept(sk_agent.listen_fd, NULL, NULL);
	if (client_fd < 0)
		return VS_ERR;

	//vs_mbedtls_agent_client_timeout_handler() timeout free it			
	agent_client_ctx = malloc(sizeof(struct vs_mbedtls_agent_client_ctx));
	if (NULL == agent_client_ctx) {
		close(client_fd);
		return VS_ERR;
	}
	
	memset(agent_client_ctx, 0, sizeof(struct vs_mbedtls_agent_client_ctx));		

	mbedtls_ssl_setup(&(agent_client_ctx->ssl_ctx), &(ctx->ssl_cfg));

	agent_client_ctx->net_ctx.fd = client_fd;

    mbedtls_ssl_set_bio(&(agent_client_ctx->ssl_ctx),
			(void *)(&(agent_client_ctx->net_ctx)), mbedtls_net_send, mbedtls_net_recv, NULL);

	ret = mbedtls_ssl_handshake(&(agent_client_ctx->ssl_ctx));
    if (ret) {
		mbedtls_ssl_free(&(agent_client_ctx->ssl_ctx));
		memset(agent_client_ctx, 0, sizeof(struct vs_mbedtls_agent_client_ctx));		
		free(agent_client_ctx);
		close(client_fd);
		return VS_ERR;
	}

	gettimeofday(&tv, NULL);
	agent_client_ctx->timestamp = tv.tv_sec;

	pthread_mutex_lock(&(sk_agent.mutex));
	if (list_push_value(sk_agent.list_client_accepted, (void *)(agent_client_ctx))) {
		pthread_mutex_unlock(&(sk_agent.mutex));
		mbedtls_ssl_free(&(agent_client_ctx->ssl_ctx));
		memset(agent_client_ctx, 0, sizeof(struct vs_mbedtls_agent_client_ctx));		
		free(agent_client_ctx);
		close(client_fd);
		return VS_ERR;
	}
	
    ev.events = EPOLLIN;
    ev.data.ptr = agent_client_ctx;

	epoll_ctl(sk_agent.epoll_fd, EPOLL_CTL_ADD, client_fd, &ev);
	pthread_mutex_unlock(&(sk_agent.mutex));

	return VS_OK;
}

/*
 * return value define see: linklist.h
 * typedef int (*item_handler_t)(void *item, size_t idx, void *user)
*/
static int vs_mbedtls_agent_list_handler(void *item, size_t idx, void *user)
{
	if (NULL == item || NULL == user)
		return 1;

	if (item == user)
		return -2;

	return 1;
}

static char vs_mbedtls_server_process_client(struct epoll_event *ep_ev)
{
	int ret = 0;
	struct timeval tv;
	struct vs_msg_head *msg_head = NULL;
	struct vs_msg_head response_msg_head;
	struct vs_mbedtls_agent_client_ctx *agent_client_ctx = NULL;

	if (NULL == ep_ev)
		return VS_ERR;

	//vs_mbedtls_server_new_client-->epoll_ctl();
	agent_client_ctx = (struct vs_mbedtls_agent_client_ctx *)ep_ev->data.ptr;
	if (NULL == agent_client_ctx)
		return VS_ERR;

	//if (0 == mbedtls_ssl_is_handshake_over(&(agent_client_ctx->ssl_ctx)));
	//	return VS_ERR;

	ret = mbedtls_ssl_read(&(agent_client_ctx->ssl_ctx), vs_sk->server.rcv_buffer, VS_SK_RCV_MAX_LEN);
	if (ret <= 0)
		return VS_ERR;

	msg_head = (struct vs_msg_head *)vs_sk->server.rcv_buffer;
	if (0 == agent_client_ctx->active) {
		//The application layer data is received for the first time
		agent_client_ctx->active = 1;
		memcpy(agent_client_ctx->dev_uid.id, msg_head->dev_uid, DEV_UNIQUE_ID_LEN);

		pthread_mutex_lock(&(sk_agent.mutex));

		//"agent_client_ctx" remove from list	
		list_foreach_value(sk_agent.list_client_accepted,
							vs_mbedtls_agent_list_handler, (void *)agent_client_ctx);

		/*
		 * "agent_client_ctx" add to hashtable.
		 * The message from the SOC can find the SOCKET-id by agent_client_ctx->dev_uid.id
		 */
		if (sk_agent.ht_client)		
			ht_set(sk_agent.ht_client,
				(void *)(agent_client_ctx->dev_uid.id), DEV_UNIQUE_ID_LEN,
				(void *)(agent_client_ctx), sizeof(struct vs_mbedtls_agent_client_ctx));
		
		pthread_mutex_unlock(&(sk_agent.mutex));
	}

	gettimeofday(&tv, NULL);
	agent_client_ctx->timestamp = tv.tv_sec;
	
	if (HEARTBEAT_CMD == msg_head->cmd)	{
		build_report_msg_head(&response_msg_head, HEARTBEAT_CMD, 0);
		mbedtls_ssl_write(&(agent_client_ctx->ssl_ctx), (char *)(&response_msg_head), sizeof(struct vs_msg_head));
	} else {
		//data enqueue. send data to soc by external socket
		send_process(AGENT_EVENT_CMD, vs_sk->server.rcv_buffer, ret, 0);
	}

	return VS_OK;
}

/*
 * return value define see: linklist.h
 * typedef int (*item_handler_t)(void *item, size_t idx, void *user)
*/
static int vs_mbedtls_agent_client_accept_timeout_handler(void *item, size_t idx, void *user)
{
	struct timeval tv;
	struct vs_mbedtls_agent_client_ctx *agent_client_ctx = NULL;
	static int timeout_list_item_num = 0;

	if (NULL == item)
		return 1;

	if (timeout_list_item_num >= VS_AGENT_TIMEOUT_SCAN_MAX) {
		timeout_list_item_num = 0;
		return 0;
	}

	timeout_list_item_num++;

	gettimeofday(&tv, NULL);
	agent_client_ctx = (struct vs_mbedtls_agent_client_ctx *)item;

	if (tv.tv_sec > (agent_client_ctx->timestamp + 60)) {
		epoll_ctl(sk_agent.epoll_fd, EPOLL_CTL_DEL, agent_client_ctx->net_ctx.fd, NULL);
		close(agent_client_ctx->net_ctx.fd);
		free(item);
		return -2;
	}

	return 1;
}

static ht_iterator_status_t vs_mbedtls_agent_client_timeout_handler(hashtable_t *table, void *value, size_t vlen, void *user)
{
	struct timeval tv;
	static int timeout_ht_item_num = 0;
	struct vs_mbedtls_agent_client_ctx *agent_client_ctx = NULL;
	
	agent_client_ctx = (struct vs_mbedtls_agent_client_ctx *)value;	

	if (NULL == value)
		return HT_ITERATOR_REMOVE;

	if (timeout_ht_item_num >= VS_AGENT_TIMEOUT_SCAN_MAX) {
		timeout_ht_item_num = 0;
		return HT_ITERATOR_STOP;
	}

	timeout_ht_item_num++;

	gettimeofday(&tv, NULL);

	if (tv.tv_sec > (agent_client_ctx->timestamp + 60)) {
		epoll_ctl(sk_agent.epoll_fd, EPOLL_CTL_DEL, agent_client_ctx->net_ctx.fd, NULL);
		close(agent_client_ctx->net_ctx.fd);
		//ht_create(16, 0, free) return call free;
		return HT_ITERATOR_REMOVE;
	}

	return HT_ITERATOR_CONTINUE;	
}

void vs_mbedtls_agent_client_timeout(EV_P_ ev_timer *w, int revents)
{

	pthread_mutex_lock(&(sk_agent.mutex));

	//delete from list	
	list_foreach_value(sk_agent.list_client_accepted,
						vs_mbedtls_agent_client_accept_timeout_handler, NULL);

	ht_foreach_value(sk_agent.ht_client, vs_mbedtls_agent_client_timeout_handler, NULL);
	
	pthread_mutex_unlock(&(sk_agent.mutex));
}

void vs_mbedtls_server_rcv(EV_P_ ev_timer *w, int revents)
{
	int i = 0;
	int nfds = -1;

	if (sk_agent.listen_fd < 0)
		return;

	nfds = epoll_wait(sk_agent.epoll_fd, sk_agent.ep_ev, (INTERNAL_CLIENT_MAX + 1), 50);
	if (nfds > (INTERNAL_CLIENT_MAX + 1) || nfds <= 0)
		return;

    for (i = 0; i < nfds; i++) {
        if (sk_agent.ep_ev[i].data.fd == sk_agent.listen_fd)
			vs_mbedtls_server_new_client(); 
        else 
			vs_mbedtls_server_process_client(&(sk_agent.ep_ev[i]));
    }

	return;
}

static int vs_mbedtls_init_agent()
{
	char ev_num = 0;
	struct vs_ep_cfg *cfg = vs_ep_cfg_get();

	if (NULL == cfg)
		return VS_ERR;

	memset(&sk_agent, 0, sizeof(struct vs_sk_agent));

	sk_agent.listen_fd = -1;
	sk_agent.epoll_fd = -1;
	
	pthread_mutex_init(&(sk_agent.mutex), NULL);

	sk_agent.ht_client = ht_create(16, 0, free);
	if (NULL == sk_agent.ht_client)
		return VS_ERR;
	
	sk_agent.list_client_accepted = list_create();
	if (NULL == sk_agent.list_client_accepted)
		return VS_ERR;

	return VS_OK;		
}

static int vs_mbedtls_init_server(struct vs_tls *tls)
{
	int i = 0;
	int ret = 0;
    int content_len = 0;
    char *content = NULL;
	size_t client_cert_name_len = 0;
	struct vs_mbedtls_context *ctx = NULL;
	struct vs_ep_cfg *cfg = vs_ep_cfg_get();
    struct sockaddr_in server_addr;
	short listen_port = 0;
	struct epoll_event ev;
	int epoll_fd = -1;
	int listen_fd = -1;

	if (NULL == tls || NULL == cfg)
		return VS_ERR;

	if (vs_mbedtls_init_agent())
		return VS_ERR;

	ctx = &server_context;

	listen_port = cfg->listen_port;

	mbedtls_ssl_config_init(&(ctx->ssl_cfg));
    mbedtls_x509_crt_init(&(ctx->x509_cert_crt));
    mbedtls_x509_crt_init(&(ctx->x509_ca_crt));
    mbedtls_pk_init(&(ctx->pkey));
	mbedtls_entropy_init(&(ctx->etpy_ctx));

	mbedtls_ctr_drbg_init(&(ctx->drbg_ctx));
	ret = mbedtls_ctr_drbg_seed(&(ctx->drbg_ctx),
					mbedtls_entropy_func,
					&(ctx->etpy_ctx),
					(const unsigned char *)("mbedtls_clt"),
					strlen("mbedtls_clt"));
	if (ret)
		return VS_ERR;

    ret = mbedtls_ssl_config_defaults(&(ctx->ssl_cfg),
								MBEDTLS_SSL_IS_SERVER,
								MBEDTLS_SSL_TRANSPORT_STREAM,
								MBEDTLS_SSL_PRESET_DEFAULT);

	mbedtls_ssl_conf_authmode(&(ctx->ssl_cfg), MBEDTLS_SSL_VERIFY_REQUIRED);
	//load cert etc.
	content = vs_pki_builtin_data(server_ca_str, &content_len);
    if (NULL == content || content_len <= 0)
        return VS_ERR;
	ret = mbedtls_x509_crt_parse(&(ctx->x509_ca_crt),
					(const unsigned char *)(content),
					content_len);
	memset(content, 0, content_len);
    free(content);
	content_len = 0;
	if (ret)
		return VS_ERR;

    content = vs_pki_builtin_data(server_cert_str, &content_len);
    if (NULL == content || content_len <= 0)
        return VS_ERR;
	ret = mbedtls_x509_crt_parse(&(ctx->x509_cert_crt),
				(const unsigned char *)(content),
				content_len);
	memset(content, 0, content_len);
	free(content);
	content_len = 0;
	if (ret)
		return VS_ERR;
	
    content = vs_pki_builtin_data(server_xstr, &content_len);
    if (NULL == content || content_len <= 0)
        return VS_ERR;
	ret = mbedtls_pk_parse_key(&(ctx->pkey),
				(const unsigned char *)(content),
				content_len,
				NULL, 0,
				mbedtls_ctr_drbg_random, NULL);
	memset(content, 0, content_len);
	free(content);
	content_len = 0;
	if (ret)
		return VS_ERR;

	//set cert ca
    mbedtls_ssl_conf_ca_chain(&(ctx->ssl_cfg), &(ctx->x509_ca_crt), NULL);
    ret = mbedtls_ssl_conf_own_cert(&(ctx->ssl_cfg), &(ctx->x509_cert_crt), &(ctx->pkey));
	if (ret)
		return VS_ERR;

	mbedtls_ssl_conf_rng(&(ctx->ssl_cfg), mbedtls_ctr_drbg_random, &(ctx->drbg_ctx));

	//server socket init
    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(listen_port);

	ret = bind(listen_fd, (struct sockaddr *)&server_addr, sizeof(server_addr));
	if (ret < 0) {
		close(listen_fd);
		return VS_ERR;
	}

    ret = listen(listen_fd, cfg->internal_client_max);
	if (ret < 0) {
		close(listen_fd);
		return VS_ERR;
	}

	epoll_fd = epoll_create1(0);
	if (epoll_fd < 0) {
		close(listen_fd);
		return VS_ERR;
	}

	ev.events = EPOLLIN;
	ev.data.fd = listen_fd;
	ret = epoll_ctl(epoll_fd, EPOLL_CTL_ADD, listen_fd, &ev);
	if (ret < 0) {
		close(listen_fd);
		close(epoll_fd);
		return VS_ERR;
	}

	sk_agent.listen_fd = listen_fd;
	sk_agent.epoll_fd = epoll_fd;
	
	return VS_OK;
}

int vs_mbedtls_init(struct vs_tls *tls)
{
	int ret = VS_ERR;
	struct vs_ep_cfg *ep_cfg = NULL;

	if (NULL == tls)
		return VS_ERR;

	ep_cfg = vs_ep_cfg_get();
	if (NULL == ep_cfg)
		return VS_ERR;

	if (NULL == vs_sk) {
		vs_sk = vs_communication_get_sk();
		if (NULL == vs_sk)
			return VS_ERR;
	}

	pthread_mutex_init(&(tls->mutex), NULL);

	tls->rcv_buffer = malloc(VS_SK_RCV_MAX_LEN);
	if (NULL == tls->rcv_buffer)
		return VS_ERR;
	tls->rcv_buffer_size = VS_SK_RCV_MAX_LEN;

	if (SOCK_TYPE_ECLIENT_ISERVER != tls->sock_type) {
		//not server
		send_data_compress = ep_cfg->event_compress; 
		
		if (send_data_compress) {
			tls->compress_mem = malloc(VS_SK_RCV_MAX_LEN);
			if (NULL == tls->compress_mem) {
				free(tls->rcv_buffer);
				return VS_ERR;
			}
			tls->compress_mem_size = VS_SK_RCV_MAX_LEN;
		}
	} else {
		ret = vs_mbedtls_init_server(tls);
		if (VS_ERR == ret) {
			if (tls->rcv_buffer)
				free(tls->rcv_buffer);

			return VS_ERR;
		}
	}

	//client
	ret = vs_mbedtls_init_client(tls);
	if (VS_ERR == ret) {
		if (tls->rcv_buffer)
			free(tls->rcv_buffer);

		if (tls->compress_mem)
			free(tls->compress_mem);
	} 

	return ret;
}

#endif //VS_TLS_OPENSSL
