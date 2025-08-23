#include "comm.h"

#if VS_TLS_OPENSSL
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <unistd.h>

#include "cmdtag.h"
#include "data_process.h"
#include "cfg_parse.h"
#include "communication.h"
#include "vs_queue_mng.h"
#include "epclientcert-builtin-data.h"
#include "epservercert-builtin-data.h"

struct vs_openssl_agent_client_ctx {
	//active: client send msg
	char active;
	//unique id
	struct dev_unique_id dev_uid;	
	uint64_t timestamp;
	SSL *client_ssl;
};

static struct vs_socket *vs_sk = NULL;
static SSL_CTX *client_ctx = NULL;
static SSL *client_ssl = NULL;

static SSL_CTX *agent_server_ctx = NULL;
//static int server_fd = -1;
//static struct epoll_event *ep_arr = NULL;
//static struct epoll_event client_ep[INTERNAL_CLIENT_MAX];
//static int ep_fd = -1;

static uint8_t send_data_compress = 0;

static struct vs_sk_agent sk_agent;

char vs_openssl_sock_stat(void)
{
	char flag = VS_OK;

	pthread_mutex_lock(&(vs_sk->client.mutex));
	if ((NULL == client_ssl)
		|| (0 == SSL_is_init_finished(client_ssl)))
		flag = VS_ERR;	
    pthread_mutex_unlock(&(vs_sk->client.mutex));	

	return flag;
}

void vs_openssl_close_sk(void)
{
	int old_fd = -1;
	pthread_mutex_lock(&(vs_sk->client.mutex));

	vs_communication_client_rcv_ev_io_stop();

	if (vs_sk->client.fd > 0) {
		close(vs_sk->client.fd);
		vs_sk->client.fd = -1;
	}

	if (client_ssl) {
		
		SSL_shutdown(client_ssl);
		SSL_free(client_ssl);
		client_ssl = NULL;
	}
    pthread_mutex_unlock(&(vs_sk->client.mutex));
}

int vs_openssl_send_fin(const unsigned char *data, size_t data_len) 
{
	int ret = 0;	
	unsigned long compress_data_len = 0;

	if (NULL == data)
		return ret;

	if (NULL == client_ssl)
		return -1;

	pthread_mutex_lock(&(vs_sk->client.mutex));
	if ((SSL_get_fd(client_ssl) <= 0)) {
		pthread_mutex_unlock(&(vs_sk->client.mutex));
        return -1;
	}

	if (send_data_compress) {
		compress_data_len = vs_sk->client.compress_mem_size;
		if (NULL == vs_sk->client.compress_mem) {
			pthread_mutex_unlock(&(vs_sk->client.mutex));
			return -1;
		}

		if (communication_compress(vs_sk->client.compress_mem, &compress_data_len, data, (unsigned long)data_len)) {
			pthread_mutex_unlock(&(vs_sk->client.mutex));
			return -1;
		}

		ret = SSL_write(client_ssl, vs_sk->client.compress_mem, compress_data_len);
	} else {
		ret = SSL_write(client_ssl, data, data_len);
	}
	
	pthread_mutex_unlock(&(vs_sk->client.mutex));

	return ret;	
}

extern char vs_offline_event_save_data(char *data, size_t data_len);
static void vs_openssl_send_do(char pri)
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

	ret = vs_openssl_send_fin((const unsigned char *)(data+sizeof(short)), data_len);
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

		vs_openssl_close_sk();
	}
}

void vs_openssl_send(EV_P_ ev_timer *w, int revents)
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
			vs_openssl_send_do(i);	
	}
}

void vs_openssl_rcv(struct ev_loop *loop, struct ev_io *io, int revents)
{
	int ret = 0;

	if (NULL == client_ssl)
		return;

	ret = SSL_read(client_ssl, vs_sk->client.rcv_buffer, vs_sk->client.rcv_buffer_size);
    
    if (ret < 0) {
        pthread_mutex_lock(&(vs_sk->client.mutex));
		vs_communication_client_rcv_ev_io_stop();
        pthread_mutex_unlock(&(vs_sk->client.mutex));
		return;	
    }

	rcv_process_entry(vs_sk->client.rcv_buffer, ret);
}

static int vs_openssl_connect_ipv4(struct sockaddr_in *sa, short port)
{
	int sk = -1;

	if (NULL == sa || NULL == client_ctx)
		return VS_ERR;

	sk = socket(AF_INET, SOCK_STREAM, 0);
	if (sk < 0)
		return VS_ERR;		

	sa->sin_family = AF_INET;
	sa->sin_port = htons(port);

	if (connect(sk, (struct sockaddr*)sa, sizeof(struct sockaddr_in)) < 0) {
		close(sk);
		return VS_ERR;
	}

	if (client_ssl) {
		SSL_shutdown(client_ssl);
		SSL_free(client_ssl);
		client_ssl = NULL;
	} else {
		client_ssl = SSL_new(client_ctx);
		if (NULL == client_ssl) {
			close(sk);
			return VS_ERR;
		}
	}

	//vs_communication_client_rcv_ev_io_start();
    SSL_set_fd(client_ssl, sk);

	if (SSL_connect(client_ssl) <= 0) {
		SSL_shutdown(client_ssl);
		SSL_free(client_ssl);
		client_ssl = NULL;
		//SSL_set_fd(client_ssl, -1);
		close(sk);
		return VS_ERR;
	}

	vs_sk->client.fd = sk;
	vs_communication_client_rcv_ev_io_start();

	return VS_OK; 
}

static int vs_openssl_connect_ipv6(struct sockaddr_in6 *sa, short port)
{
	int sk = -1;

	if (NULL == sa || NULL == client_ctx)
		return VS_ERR;

	sk = socket(AF_INET6, SOCK_STREAM, 0);
	if (sk < 0)
		return VS_ERR;		

	sa->sin6_family = AF_INET6;
	sa->sin6_port = htons(port);

	if (connect(sk, (struct sockaddr*)sa, sizeof(struct sockaddr_in6)) < 0) {
		close(sk);
		return VS_ERR;
	}

	if (client_ssl) {
		SSL_shutdown(client_ssl);
		SSL_free(client_ssl);
		client_ssl = NULL;
	} else {
		client_ssl = SSL_new(client_ctx);
		if (NULL == client_ssl) {
			close(sk);
			return VS_ERR;
		}
	}

	//vs_communication_client_rcv_ev_io_start();
    SSL_set_fd(client_ssl, sk);

	if (SSL_connect(client_ssl) <= 0) {
		SSL_shutdown(client_ssl);
		SSL_free(client_ssl);
		client_ssl = NULL;
		//SSL_set_fd(client_ssl, -1);
		close(sk);
		return VS_ERR;
	}

	vs_sk->client.fd = sk;
	vs_communication_client_rcv_ev_io_start();
	
	return VS_OK; 
}

static int vs_openssl_connect_do()
{
	struct sockaddr_in sa;
	struct sockaddr_in6 sa6;
	struct vs_ep_cfg *cfg = vs_ep_cfg_get();
	struct addrinfo hints, *res;
	struct addrinfo *loop = NULL;
	
	if (NULL == cfg)
		return VS_ERR;

	memset(&sa, 0, sizeof(struct sockaddr_in));
	memset(&sa6, 0, sizeof(struct sockaddr_in6));

	//for dot-decimal notation
	if (inet_pton(AF_INET, cfg->remote_addr, &(sa.sin_addr)))
		return vs_openssl_connect_ipv4(&sa, cfg->remote_port);
	
	if (inet_pton(AF_INET6, cfg->remote_addr, &(sa6.sin6_addr)))
		return vs_openssl_connect_ipv6(&sa6, cfg->remote_port);
		
	//for domain
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;

	if (getaddrinfo(cfg->remote_addr, NULL, &hints, &res))
		return VS_ERR;

	for (loop = res; loop != NULL; loop = loop->ai_next) {
		if (loop->ai_family == AF_INET) {
			return vs_openssl_connect_ipv4((struct sockaddr_in *)(loop->ai_addr), cfg->remote_port);	
		} else if (loop->ai_family == AF_INET6) {
			return vs_openssl_connect_ipv6((struct sockaddr_in6 *)(loop->ai_addr), cfg->remote_port);
		}
	}

	return VS_OK;
}

void vs_openssl_connect(EV_P_ ev_timer *w, int revents)
{
	pthread_mutex_lock(&(vs_sk->client.mutex));	
    if (NULL == client_ssl || (SSL_get_fd(client_ssl) <= 0))
		vs_openssl_connect_do();
    pthread_mutex_unlock(&(vs_sk->client.mutex));	
}

static int vs_openssl_init_client(struct vs_tls *tls)
{
    int content_len = 0;
    char *content = NULL;
	BIO *bio_ca = NULL;
	X509 *ca = NULL;
	BIO *bio_cert = NULL;
	X509 *cert = NULL;
	BIO *bio_key = NULL;
	EVP_PKEY *key = NULL;

	SSL_library_init();
	SSL_load_error_strings();
	OpenSSL_add_all_algorithms();

	client_ctx = SSL_CTX_new(TLS_client_method());
	if (NULL == client_ctx)
		return VS_ERR;

	/* ********************* load ca ********************* */
	content = vs_pki_builtin_data(ca_str, &content_len);
    if (NULL == content || content_len <= 0) {
		SSL_CTX_free(client_ctx);
        return VS_ERR;
	}

	//-1: BIO_new_mem_buf() call strlen	
	bio_ca = BIO_new_mem_buf((void *)content, -1);
	if(NULL == bio_ca) {
		SSL_CTX_free(client_ctx);
		memset(content, 0, content_len);
		free(content);
		return VS_ERR;
	}
	ca = PEM_read_bio_X509(bio_ca, NULL, NULL, NULL);
	if (NULL == ca) {
		SSL_CTX_free(client_ctx);
		memset(content, 0, content_len);
		free(content);
		BIO_free(bio_ca);
		return VS_ERR;
	}
	BIO_free(bio_ca);
	memset(content, 0, content_len);
	free(content);

	/* ********************* load cert ********************* */
	content = vs_pki_builtin_data(client_cert_str, &content_len);
    if (NULL == content || content_len <= 0) {
		SSL_CTX_free(client_ctx);
		X509_free(ca);
        return VS_ERR;
	}
	
	bio_cert = BIO_new_mem_buf((void *)content, -1);
	if (NULL == bio_cert) {
		SSL_CTX_free(client_ctx);
		X509_free(ca);
		memset(content, 0, content_len);
		free(content);
        return VS_ERR;
	}	
	cert = PEM_read_bio_X509(bio_cert, NULL, NULL, NULL);
	if (NULL == cert) {
		SSL_CTX_free(client_ctx);
		X509_free(ca);
		BIO_free(bio_cert);
		memset(content, 0, content_len);
		free(content);
        return VS_ERR;

	}	
	BIO_free(bio_cert);
	memset(content, 0, content_len);
	free(content);

	/* ********************* load x ********************* */
	content = vs_pki_builtin_data(client_xstr, &content_len);
    if (NULL == content || content_len <= 0) {
		SSL_CTX_free(client_ctx);
		X509_free(ca);
		X509_free(cert);
        return VS_ERR;
	}
	
	bio_key = BIO_new_mem_buf((void *)content, -1);
	if (NULL == bio_key) {
		SSL_CTX_free(client_ctx);
		X509_free(ca);
		X509_free(cert);

		memset(content, 0, content_len);
		free(content);
        return VS_ERR;
	}
	key = PEM_read_bio_PrivateKey(bio_key, NULL, NULL, NULL);
	if (NULL == key) {
		SSL_CTX_free(client_ctx);
		X509_free(ca);
		X509_free(cert);

		BIO_free(bio_key);
		memset(content, 0, content_len);
		free(content);
        return VS_ERR;
	}	
	BIO_free(bio_key);
	memset(content, 0, content_len);
	free(content);

	/* ********************* set cert and check ********************* */
	if (SSL_CTX_add_extra_chain_cert(client_ctx, ca) <= 0) {	
		X509_free(ca);
		X509_free(cert);
		EVP_PKEY_free(key);
		return VS_ERR;
	}

	if (SSL_CTX_use_certificate(client_ctx, cert) <= 0) {
		X509_free(ca);
		X509_free(cert);
		EVP_PKEY_free(key);
		return VS_ERR;
	}

	if (SSL_CTX_use_PrivateKey(client_ctx, key) <= 0) {
		X509_free(ca);
		X509_free(cert);
		EVP_PKEY_free(key);
		return VS_ERR;
	}

	if (!SSL_CTX_check_private_key(client_ctx)) {
		X509_free(ca);
		X509_free(cert);
		EVP_PKEY_free(key);
		return VS_ERR;
	}

	return VS_OK;
}

static char vs_openssl_server_new_client(void)
{
	int ret = 0;
	struct timeval tv;
	int client_fd = -1;
	struct epoll_event ev;
	struct sockaddr_in client_addr;
	socklen_t client_len = sizeof(client_addr);
	
	client_fd = accept(sk_agent.listen_fd, NULL, NULL);
	if (client_fd < 0)
		return VS_ERR;

	memset(&client_addr, 0, sizeof(client_addr)); 
	    
	client_fd = accept(sk_agent.listen_fd, (struct sockaddr*)&client_addr, &client_len);
    if (client_fd < 0)
		return  VS_ERR;

	ev.events = EPOLLIN;
	ev.data.fd = client_fd;
	epoll_ctl(sk_agent.epoll_fd, EPOLL_CTL_ADD, client_fd, &ev);

	return VS_OK;
}

static char vs_openssl_server_process_client(struct epoll_event *ep_ev)
{
	int bytes = 0;
	int ret = 0;
	SSL *client_ssl = NULL;
	struct timeval tv;
	struct vs_msg_head *msg_head = NULL;
	struct vs_msg_head response_msg_head;
	struct vs_openssl_agent_client_ctx *agent_client_ctx = NULL;
	
	client_ssl = (SSL *)ep_ev->data.ptr;
	if (NULL == client_ssl) {
		agent_client_ctx = malloc(sizeof(struct vs_openssl_agent_client_ctx));
		if (NULL == agent_client_ctx)
			return VS_ERR;

		client_ssl = SSL_new(agent_server_ctx);
		if (NULL == client_ssl) {
			free(agent_client_ctx);
			return VS_ERR;
		}

		SSL_set_fd(client_ssl, ep_ev->data.fd);
	    if (SSL_accept(client_ssl) <= 0) {
			free(agent_client_ctx);
			close(ep_ev->data.fd);
			SSL_free(client_ssl);
			
			return VS_ERR;
	    }
	
		ep_ev->data.ptr = client_ssl;

		gettimeofday(&tv, NULL);
		agent_client_ctx->timestamp = tv.tv_sec;
		agent_client_ctx->client_ssl = client_ssl;
	}

	bytes = SSL_read(client_ssl, vs_sk->server.rcv_buffer, VS_SK_RCV_MAX_LEN);
	if (bytes <= 0) {
		close(ep_ev->data.fd);
		SSL_free(client_ssl);	
		ep_ev->data.ptr = NULL;	
		
		//timer free agent_client_ctx 
		return VS_ERR;
	}

	msg_head = (struct vs_msg_head *)vs_sk->server.rcv_buffer;

	if (0 == agent_client_ctx->active) {
		//The application layer data is received for the first time
		agent_client_ctx->active = 1;
		memcpy(agent_client_ctx->dev_uid.id, msg_head->dev_uid, DEV_UNIQUE_ID_LEN);

		pthread_mutex_lock(&(sk_agent.mutex));

		/*
		 * "agent_client_ctx" add to hashtable.
		 * The message from the SOC can find the SOCKET-id by agent_client_ctx->dev_uid.id
		 */
		if (sk_agent.ht_client)		
			ht_set(sk_agent.ht_client,
				(void *)(agent_client_ctx->dev_uid.id), DEV_UNIQUE_ID_LEN,
				(void *)(agent_client_ctx), sizeof(struct vs_openssl_agent_client_ctx));
		
		pthread_mutex_unlock(&(sk_agent.mutex));
	}

	gettimeofday(&tv, NULL);
	agent_client_ctx->timestamp = tv.tv_sec;

	if (HEARTBEAT_CMD == msg_head->cmd)	{
		build_report_msg_head(&response_msg_head, HEARTBEAT_CMD, 0);
		SSL_write(client_ssl, (const void *)(&response_msg_head), sizeof(struct vs_msg_head));
	} else {
		//data enqueue. send data to soc by external socket
		send_process(AGENT_EVENT_CMD, vs_sk->server.rcv_buffer, bytes, 0);
	}

	return VS_OK;
}

static ht_iterator_status_t vs_openssl_agent_client_timeout_handler(hashtable_t *table,
														void *value, size_t vlen, void *user)
{
	int fd = -1;
	struct timeval tv;
	static int timeout_ht_item_num = 0;
	struct vs_openssl_agent_client_ctx *agent_client_ctx = NULL;
	
	agent_client_ctx = (struct vs_openssl_agent_client_ctx *)value;	

	if (NULL == value)
		return HT_ITERATOR_REMOVE;

	if (timeout_ht_item_num >= VS_AGENT_TIMEOUT_SCAN_MAX) {
		timeout_ht_item_num = 0;
		return HT_ITERATOR_STOP;
	}

	timeout_ht_item_num++;

	gettimeofday(&tv, NULL);

	if (tv.tv_sec > (agent_client_ctx->timestamp + 60)) {
		fd = SSL_get_fd(agent_client_ctx->client_ssl);
		epoll_ctl(sk_agent.epoll_fd, EPOLL_CTL_DEL, fd, NULL);
		close(fd);
		
		SSL_shutdown(client_ssl);
		SSL_free(client_ssl);
		//ht_create(16, 0, free) return call free agent_client_ctx;
		return HT_ITERATOR_REMOVE;
	}

	return HT_ITERATOR_CONTINUE;	
}

void vs_openssl_agent_client_timeout(EV_P_ ev_timer *w, int revents)
{

	pthread_mutex_lock(&(sk_agent.mutex));

	ht_foreach_value(sk_agent.ht_client, vs_openssl_agent_client_timeout_handler, NULL);
	
	pthread_mutex_unlock(&(sk_agent.mutex));
}

void vs_openssl_server_rcv(EV_P_ ev_timer *w, int revents)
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
			vs_openssl_server_new_client(); 
        else 
			vs_openssl_server_process_client(&(sk_agent.ep_ev[i]));
    }
}

static int vs_openssl_init_agent()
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

static int vs_openssl_init_server(struct vs_tls *tls)
{
	int content_len = 0;
    char *content = NULL;
    const SSL_METHOD *method = NULL; 
	BIO *bio_ca = NULL;
	X509 *ca = NULL;
	BIO *bio_cert = NULL;
	X509 *cert = NULL;
	BIO *bio_key = NULL;
	EVP_PKEY *key = NULL;
	//vehicle internal server only support ipv4
	struct sockaddr_in addr;
	struct vs_ep_cfg *ep_cfg = NULL;
	short port = 0;
	int block_flags = -1;
	struct epoll_event ev;
	int ep_fd = -1;
	int listen_fd = -1;

	if (NULL == tls)
		return VS_ERR;

	if (vs_openssl_init_agent())
		return VS_ERR;

	ep_cfg = vs_ep_cfg_get();
	if (NULL == ep_cfg)
		return VS_ERR;

    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();

	method = SSLv23_server_method();
	if (NULL == method)
		return VS_ERR;

	agent_server_ctx = SSL_CTX_new(method);
    if (NULL == agent_server_ctx)
		return VS_ERR;

	SSL_CTX_set_ecdh_auto(agent_server_ctx, 1);

	/* ********************* load ca ********************* */
	content = vs_pki_builtin_data(server_ca_str, &content_len);
    if (NULL == content || content_len <= 0) {
		SSL_CTX_free(agent_server_ctx);
        return VS_ERR;
	}

	//-1: BIO_new_mem_buf() call strlen	
	bio_ca = BIO_new_mem_buf((void *)content, -1);
	if(NULL == bio_ca) {
		SSL_CTX_free(agent_server_ctx);
		memset(content, 0, content_len);
		free(content);
		return VS_ERR;
	}
	ca = PEM_read_bio_X509(bio_ca, NULL, NULL, NULL);
	if (NULL == ca) {
		SSL_CTX_free(agent_server_ctx);
		memset(content, 0, content_len);
		free(content);
		BIO_free(bio_ca);
		return VS_ERR;
	}
	BIO_free(bio_ca);
	memset(content, 0, content_len);
	free(content);

	/* ********************* load cert ********************* */
	content = vs_pki_builtin_data(server_cert_str, &content_len);
    if (NULL == content || content_len <= 0) {
		SSL_CTX_free(agent_server_ctx);
		X509_free(ca);
        return VS_ERR;
	}
	
	bio_cert = BIO_new_mem_buf((void *)content, -1);
	if (NULL == bio_cert) {
		SSL_CTX_free(agent_server_ctx);
		X509_free(ca);
		memset(content, 0, content_len);
		free(content);
        return VS_ERR;
	}	
	cert = PEM_read_bio_X509(bio_cert, NULL, NULL, NULL);
	if (NULL == cert) {
		SSL_CTX_free(agent_server_ctx);
		X509_free(ca);
		BIO_free(bio_cert);
		memset(content, 0, content_len);
		free(content);
        return VS_ERR;

	}	
	BIO_free(bio_cert);
	memset(content, 0, content_len);
	free(content);

	/* ********************* load x ********************* */
	content = vs_pki_builtin_data(server_xstr, &content_len);
    if (NULL == content || content_len <= 0) {
		SSL_CTX_free(agent_server_ctx);
		X509_free(ca);
		X509_free(cert);
        return VS_ERR;
	}
	
	bio_key = BIO_new_mem_buf((void *)content, -1);
	if (NULL == bio_key) {
		SSL_CTX_free(agent_server_ctx);
		X509_free(ca);
		X509_free(cert);

		memset(content, 0, content_len);
		free(content);
        return VS_ERR;
	}
	key = PEM_read_bio_PrivateKey(bio_key, NULL, NULL, NULL);
	if (NULL == key) {
		SSL_CTX_free(agent_server_ctx);
		X509_free(ca);
		X509_free(cert);

		BIO_free(bio_key);
		memset(content, 0, content_len);
		free(content);
        return VS_ERR;
	}	
	BIO_free(bio_key);
	memset(content, 0, content_len);
	free(content);

	/* ********************* set cert and check ********************* */
	if (SSL_CTX_add_extra_chain_cert(agent_server_ctx, ca) <= 0) {	
		X509_free(ca);
		X509_free(cert);
		EVP_PKEY_free(key);
		return VS_ERR;
	}

	if (SSL_CTX_use_certificate(agent_server_ctx, cert) <= 0) {
		X509_free(ca);
		X509_free(cert);
		EVP_PKEY_free(key);
		return VS_ERR;
	}

	if (SSL_CTX_use_PrivateKey(agent_server_ctx, key) <= 0) {
		X509_free(ca);
		X509_free(cert);
		EVP_PKEY_free(key);
		return VS_ERR;
	}

	if (!SSL_CTX_check_private_key(agent_server_ctx)) {
		X509_free(ca);
		X509_free(cert);
		EVP_PKEY_free(key);
		return VS_ERR;
	}

	listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	if (listen_fd < 0)
		return VS_ERR;

    memset(&addr, 0, sizeof(addr));
	
	port = ep_cfg->listen_port;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);

	if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
		close(listen_fd);
		return VS_ERR;
	}

	if (listen(listen_fd, ep_cfg->internal_client_max) < 0) {
		close(listen_fd);
		return VS_ERR;
	}

	block_flags = fcntl(listen_fd, F_GETFL, 0);
	if (block_flags < 0) {
		close(listen_fd);
		return VS_ERR;
	}

	if (fcntl(listen_fd, F_SETFL, block_flags | O_NONBLOCK) < 0) {
		close(listen_fd);
		return VS_ERR;
	}
	
	ep_fd = epoll_create1(0);
	if (ep_fd < 0) {
		close(listen_fd);
		return VS_ERR;
	}

    ev.events = EPOLLIN;
    ev.data.fd = listen_fd;
    if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, listen_fd, &ev)) {
		close(ep_fd);
		close(listen_fd);
	}

	sk_agent.listen_fd = listen_fd;
	sk_agent.epoll_fd = ep_fd;	

	return VS_OK;
}

int vs_openssl_init(struct vs_tls *tls)
{
	int ret = VS_ERR;
	struct vs_ep_cfg *ep_cfg = NULL;

	if (NULL == tls)
		return VS_ERR;

	ep_cfg = vs_ep_cfg_get();
	if (NULL == ep_cfg)
		return VS_ERR;

	vs_sk = vs_communication_get_sk();
	if (NULL == vs_sk)
		return VS_ERR;

	pthread_mutex_init(&(tls->mutex), NULL);
	vs_sk->client.fd = -1;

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
		ret = vs_openssl_init_server(tls);
		if (VS_ERR == ret) {
			if (tls->rcv_buffer)
				free(tls->rcv_buffer);

			return VS_ERR;
		}
	}

	//client
	ret = vs_openssl_init_client(tls); 
	if (VS_ERR == ret) {
		if (tls->rcv_buffer)
			free(tls->rcv_buffer);

		if (tls->compress_mem)
			free(tls->compress_mem);
	} 

	return ret;
}

#endif // VS_TLS_OPENSSL
