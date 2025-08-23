#include "suricata-common.h"
#include "data_process.h"
#include "app-layer-ssl.h"
#include "audit-layer7.h"
#include "cmdtag.h"
#include "data_deduplication.h"

#define AUDIT_SSL_ERRCODE_MAX	32
#define AUDIT_SSL_DATA_MAX_LEN	1024
#define AUDIT_SSL_MAX_128		128
#define AUDIT_SSL_MAX_64		64

struct SslAuditData {
	uint8_t first_time[8];
	uint8_t src_port[2];
	uint8_t dst_port[2];
	uint8_t trans_proto;
	/* flag: handshake ok/err */
	uint8_t flag;
	uint8_t ip_type;
	//src ip(variable-length. 4 or 16)
	//dst ip (variable-length. 4 or 16)
};

struct SslDedupKey {
	uint8_t dst_port[2];
	uint8_t trans_proto;
	/* flag: handshake ok/err */
	uint8_t flag;
	uint8_t ip_type;
	uint8_t src_ip[16];
	uint8_t dst_ip[16];
	/* host */
	uint8_t sni[AUDIT_SSL_MAX_64];
};

struct SslDedupData {
	uint8_t first_time[8];
	uint8_t start_time[8];
	uint8_t end_time[8];
	uint16_t times;
	uint16_t src_port_num;
	uint16_t src_port_list[AUDIT_SSL_MAX_128];	
};

static void AuditSslDedupCallback(void *key, size_t klen, void *data, size_t dlen)
{
	struct vs_msg_tl *tl = NULL;
	uint8_t audit_data[AUDIT_SSL_DATA_MAX_LEN] = {0};
	uint16_t *out_t = NULL;
	uint16_t data_len = 0;
	struct SslDedupKey *sdk = (struct SslDedupKey *)key;
	struct SslDedupData *sdd = (struct SslDedupData *)data;
	struct SslAuditData *sslad = NULL;
	uint64_t utime = 0;
	uint16_t sni_len = 0;
	uint16_t spi = 0;
	
	if (NULL == key || klen != sizeof(struct SslDedupKey)
		|| NULL == data || dlen != sizeof(struct SslDedupData))
		return;
	
	tl = (struct vs_msg_tl *)audit_data;
	out_t = (uint16_t *)(tl->len);
	data_len += sizeof(struct vs_msg_tl);

	if (sdk->flag)
		tl->tag = AUDIT_SSL_ERR_TAG;
	else		
		tl->tag = AUDIT_SSL_DONE_TAG;

	sslad = (struct SslAuditData *)(&audit_data[data_len]);
	utime = *(uint64_t *)(sdd->first_time);
	*(uint64_t *)(sslad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);

	*(uint16_t *)(sslad->src_port) = htons(sdd->src_port_list[0]); 
	*(uint16_t *)(sslad->dst_port) = htons(*(uint16_t *)(sdk->dst_port));
	sslad->trans_proto = sdk->trans_proto; 
	sslad->flag = sdk->flag;
	sslad->ip_type = sdk->ip_type;

	data_len += sizeof(struct SslAuditData);
	if (4 == sdk->ip_type) {
		memcpy(&audit_data[data_len], sdk->src_ip, 4);
		data_len += 4;
		memcpy(&audit_data[data_len], sdk->dst_ip, 4);
		data_len += 4;
	} else {
		memcpy(&audit_data[data_len], sdk->src_ip, 16);
		data_len += 16;
		memcpy(&audit_data[data_len], sdk->dst_ip, 16);
		data_len += 16;
	}

	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_SSL_DEDUP_SUBTAG;
	*(uint16_t *)(tl->len) = htons(sizeof(sdd->start_time)
									+ sizeof(sdd->end_time)
									+ sizeof(sdd->times)
									+ sizeof(sdd->src_port_num)
									+ 2*sdd->src_port_num);
	data_len += sizeof(struct vs_msg_tl);

	utime = *(uint64_t *)(sdd->start_time); 
	*(uint64_t *)(&audit_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
	data_len += sizeof(sdd->start_time);
	 
	utime = *(uint64_t *)(sdd->end_time); 
	*(uint64_t *)(&audit_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
	data_len += sizeof(sdd->end_time);

	*(uint16_t *)(&audit_data[data_len]) = htons(sdd->times);
	data_len += sizeof(sdd->times);

	*(uint16_t *)(&audit_data[data_len]) = htons(sdd->src_port_num);
	data_len += sizeof(uint16_t);
		
	for (spi = 0; spi < AUDIT_SSL_MAX_128 && spi < sdd->src_port_num; spi++) {
		*(uint16_t *)(&audit_data[data_len]) = htons(sdd->src_port_list[spi]);
		data_len += sizeof(uint16_t);
	}

	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_SSL_SNI_SUBTAG;
	sni_len = strlen((const char *)(sdk->sni));
	if (sni_len > AUDIT_SSL_MAX_64)
		sni_len = AUDIT_SSL_MAX_64;
	*(uint16_t *)(tl->len) = htons(sni_len); 
	data_len += sizeof(struct vs_msg_tl);
	if (sni_len)
		memcpy(&audit_data[data_len], sdk->sni, sni_len);
	data_len += sni_len;

	*out_t = htons(data_len - sizeof(struct vs_msg_tl));
	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);
}

static void AuditSslDedupReset(struct SslDedupData *sdd)
{
	if (NULL == sdd)
		return;

	*(uint64_t *)(sdd->start_time) = *(uint64_t *)(sdd->end_time);
	memset(sdd->end_time, 0, sizeof(sdd->end_time));

	sdd->times = 0;
	sdd->src_port_num = 0;
}

/* 0: send to vsoc */
static uint8_t AuditSslDedup(struct SslDedupKey dedup_key, uint16_t src_port,
							struct SslDedupData **rt_sdd,
							uint8_t ip_type, uint64_t *first_time)
{
	int i = 0;
	uint64_t utime = 0;
	uint8_t port_cache_flag = 1;
	void *value = NULL;
	struct SslDedupData *sdd = NULL;
	struct timeval time;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	value = data_dedup_ht_get((void *)(&dedup_key), sizeof(struct SslDedupKey));
	if (NULL == value) {
		value = data_dedup_malloc(sizeof(struct SslDedupData), AuditSslDedupCallback);
		if (NULL == value)
			return 0;

		sdd = (struct SslDedupData *)value;
		sdd->src_port_num = 0;
		sdd->times = 0;

		*(uint64_t *)(sdd->start_time) = utime;	
		*(uint64_t *)(sdd->first_time) = utime;
		*first_time = utime;
	
		data_dedup_ht_set((void *)(&dedup_key), sizeof(struct SslDedupKey),
							value, sizeof(struct SslDedupData));

		return 0;
	}

	data_dedup_active(value);

	sdd = (struct SslDedupData *)value;
	/* AuditSslDedupReset(). recount*/
	if (0 == *(uint64_t *)(sdd->start_time)) {
		*(uint64_t *)(sdd->start_time) = utime;
		*first_time = *(uint64_t *)(sdd->first_time);
		return 0;
	}

	sdd->times += 1;

	*first_time = *(uint64_t *)(sdd->first_time);
	if (sdd->src_port_num < AUDIT_SSL_MAX_128) {
		
		for (i = 0; i < sdd->src_port_num; i++) {
			if (src_port == sdd->src_port_list[i]) {
				port_cache_flag = 0;
				break;
			}
		}
	
		if (port_cache_flag) {	
			sdd->src_port_list[sdd->src_port_num] = src_port;
			sdd->src_port_num += 1;
		}
	}

	*rt_sdd = sdd;
	if (utime > (*(uint64_t *)(sdd->start_time) + AUDIT_LAYER7_SEND_INTERVAL*1000)) {
		*(uint64_t *)(sdd->end_time) = utime;
		return 0;
	} else {
		return 1;
	}

	return 1;
}

/*
 * struct SslAuditData + sip + dip
 *				+ ssl_state->current_flags(4 bytes)/errnum(2bytes)+errcode
 *				+ sub tlv
 *
 * flag = 0: handshake ok. ssl_state->current_flags
 * flag = 1: handshake err. error reason see ssl_state->decoder_events
 *
 * sub tlv: AUDIT_SSL_SUBJECT_SUBTAG		v max len 128
 *		    AUDIT_SSL_ISSUER_SUBTAG			v max len 128 
 *		    AUDIT_SSL_FINGERPRINT_SUBTAG	v max len 128
 *		    AUDIT_SSL_SNI_SUBTAG			v max len 64(host)
 */
static void AuditSSLFin(SSLState *ssl_state, uint8_t direction)
{
	struct vs_msg_tl *tl = NULL;
	uint8_t audit_data[AUDIT_SSL_DATA_MAX_LEN] = {0};
	uint16_t *out_t = NULL;
	uint16_t data_len = 0;
	uint16_t ev_num = 0;
	uint16_t ev_index = 0;
	size_t str_len = 0;
	uint16_t ip_len = 0;
	struct SslAuditData *sslad = NULL;
	struct SslDedupKey sdk;
	struct SslDedupData *sdd = NULL;
	struct timeval time;
	uint64_t utime = 0;
	uint16_t spi = 0;
	
	if (NULL == ssl_state
		|| NULL == ssl_state->f
		|| ssl_state->f->audit_send)
		return;
	
	tl = (struct vs_msg_tl *)audit_data;
	out_t = (uint16_t *)(tl->len);
	data_len += sizeof(struct vs_msg_tl);

	sslad = (struct SslAuditData *)(&(audit_data[data_len]));
	*(uint16_t *)(sslad->src_port) = htons(ssl_state->f->sp);
	*(uint16_t *)(sslad->dst_port) = htons(ssl_state->f->dp);

	sslad->trans_proto = ssl_state->f->proto;

	if (ssl_state->f->flags & FLOW_IPV4) {
		ip_len = 4;
		sslad->ip_type = 4;
	} else {
		ip_len = 16;
		sslad->ip_type = 6;
	}

	data_len += sizeof(struct SslAuditData);

	memcpy(&(audit_data[data_len]),
			ssl_state->f->src.addr_data8, ip_len);
	data_len += ip_len;

	memcpy(&(audit_data[data_len]),
			ssl_state->f->dst.addr_data8, ip_len);
	data_len += ip_len;

	if (ssl_state->decoder_events) {
		/* handshake fail */
		sslad->flag = 1;
	}

	/* data dedup */
	memset(&sdk, 0, sizeof(struct SslDedupKey));
	*(uint16_t *)(sdk.dst_port) = ssl_state->f->dp;
	sdk.trans_proto = ssl_state->f->proto;
	if (ssl_state->decoder_events)
		sdk.flag = 1;
	sdk.ip_type = sslad->ip_type; 	
	memcpy(sdk.src_ip,
			ssl_state->f->src.addr_data8, ip_len);
	memcpy(sdk.dst_ip,
			ssl_state->f->dst.addr_data8, ip_len);

	if (ssl_state->client_connp.sni)
		snprintf((char *)(sdk.sni), AUDIT_SSL_MAX_64, "%s", ssl_state->client_connp.sni);

	if (AuditSslDedup(sdk, ssl_state->f->sp, &sdd,
					sslad->ip_type, &utime)) {
		ssl_state->f->audit_send = 1;
		return; 
	}
	
	if (0 == utime) {
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
	}

	*(uint64_t *)(sslad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 

	if (NULL == ssl_state->decoder_events) {
		tl->tag = AUDIT_SSL_DONE_TAG;
	
		/* 1 is flag byte */
		*(uint32_t *)(&audit_data[data_len]) = htonl(ssl_state->flags);

		data_len += sizeof(uint32_t);		
	} else {
		if (ssl_state->decoder_events->events) {
			tl->tag = AUDIT_SSL_ERR_TAG;

			/* 
			 * error code 1 byte.
			 * TLS_DECODER_EVENT_INVALID_SSLV2_HEADER
			 *
			 */
			ev_num = ssl_state->decoder_events->cnt;
			if (ev_num > AUDIT_SSL_ERRCODE_MAX)
				ev_num = AUDIT_SSL_ERRCODE_MAX;
			
			*(uint16_t *)(&audit_data[data_len]) = htons(ev_num);
			data_len += sizeof(uint16_t);
	
			/* event */
			for (ev_index = 0; ev_index < ev_num; ev_index++) {
				audit_data[data_len] = ssl_state->decoder_events->events[ev_index];
				data_len += 1;
			}	
		}	
	}

	if (sdd) {	
		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_SSL_DEDUP_SUBTAG;
		*(uint16_t *)(tl->len) = htons(sizeof(sdd->start_time)
									+ sizeof(sdd->end_time)
									+ sizeof(sdd->times)
									+ sizeof(sdd->src_port_num)
									+ 2*sdd->src_port_num);
		data_len += sizeof(struct vs_msg_tl);

		utime = *(uint64_t *)(sdd->start_time); 
		*(uint64_t *)(&audit_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
		data_len += sizeof(sdd->start_time);
		 
		utime = *(uint64_t *)(sdd->end_time); 
		*(uint64_t *)(&audit_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
		data_len += sizeof(sdd->end_time);

		*(uint16_t *)(&audit_data[data_len]) = htons(sdd->times);
		data_len += sizeof(sdd->times);
		
		*(uint16_t *)(&audit_data[data_len]) = htons(sdd->src_port_num);
		data_len += sizeof(uint16_t);
		
		for (spi = 0; spi < AUDIT_SSL_MAX_128 && spi < sdd->src_port_num; spi++) {
			*(uint16_t *)(&audit_data[data_len]) = htons(sdd->src_port_list[spi]);
			data_len += sizeof(uint16_t);
		}
	
		AuditSslDedupReset(sdd);
	}

	/* AUDIT_SSL_SNI_SUBTAG */
	if (ssl_state->client_connp.sni) {
		str_len = strlen(ssl_state->client_connp.sni);

		if (str_len > AUDIT_SSL_MAX_64)
			str_len = AUDIT_SSL_MAX_64;

		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_SSL_SNI_SUBTAG;
		*(uint16_t *)(tl->len) = htons(str_len); 
		data_len += sizeof(struct vs_msg_tl);

		memcpy((void *)(&audit_data[data_len]),
				ssl_state->client_connp.sni,
				str_len);

		data_len += str_len;
	}

	/* AUDIT_SSL_SUBJECT_SUBTAG */
	if (((0 == direction) && ssl_state->client_connp.cert0_subject)
		|| (direction && ssl_state->server_connp.cert0_subject)) {

		if (0 == direction)
			str_len = strlen(ssl_state->client_connp.cert0_subject);
		else
			str_len = strlen(ssl_state->server_connp.cert0_subject);

		if (str_len > AUDIT_SSL_MAX_128)
			str_len = AUDIT_SSL_MAX_128;

		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_SSL_SUBJECT_SUBTAG;
		*(uint16_t *)(tl->len) = htons(str_len); 
		data_len += sizeof(struct vs_msg_tl);

		if (0 == direction)
			memcpy((void *)(&audit_data[data_len]),
					ssl_state->client_connp.cert0_subject,
					str_len);
		else
			memcpy((void *)(&audit_data[data_len]),
					ssl_state->server_connp.cert0_subject,
					str_len);

		data_len += str_len;
	}

	/* AUDIT_SSL_ISSUER_SUBTAG */
	if (((0 == direction) && ssl_state->client_connp.cert0_issuerdn)
		|| (direction && ssl_state->server_connp.cert0_issuerdn)) {

		if (0 == direction)
			str_len = strlen(ssl_state->client_connp.cert0_issuerdn);
		else
			str_len = strlen(ssl_state->server_connp.cert0_issuerdn);

		if (str_len > AUDIT_SSL_MAX_128)
			str_len = AUDIT_SSL_MAX_128;

		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_SSL_ISSUER_SUBTAG;
		*(uint16_t *)(tl->len) = htons(str_len); 
		data_len += sizeof(struct vs_msg_tl);
	
		if (0 == direction)
			memcpy((void *)(&audit_data[data_len]),
					ssl_state->client_connp.cert0_issuerdn,
					str_len);
		else
			memcpy((void *)(&audit_data[data_len]),
					ssl_state->server_connp.cert0_issuerdn,
					str_len);
				
		data_len += str_len;
	}

	/* AUDIT_SSL_FINGERPRINT_SUBTAG */
	if (((0 == direction) && ssl_state->client_connp.cert0_fingerprint)
		|| (direction && ssl_state->server_connp.cert0_fingerprint)) {

		if (0 == direction)
			str_len = strlen(ssl_state->client_connp.cert0_fingerprint);
		else
			str_len = strlen(ssl_state->server_connp.cert0_fingerprint);

		if (str_len > AUDIT_SSL_MAX_128)
			str_len = AUDIT_SSL_MAX_128;

		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_SSL_FINGERPRINT_SUBTAG;
		*(uint16_t *)(tl->len) = htons(str_len); 
		data_len += sizeof(struct vs_msg_tl);
			
		if (0 == direction)
			memcpy((void *)(&audit_data[data_len]),
					ssl_state->client_connp.cert0_fingerprint,
					str_len);
		else
			memcpy((void *)(&audit_data[data_len]),
					ssl_state->server_connp.cert0_fingerprint,
					str_len);
				
		data_len += str_len;
	}
	
	*out_t = htons(data_len - sizeof(struct vs_msg_tl));

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);

	ssl_state->f->audit_send = 1;
}

static int AuditSSL(Flow *f, const int direction, const uint8_t *input, uint32_t input_len)
{	
	SSLState *alstate = (SSLState *)f->alstate;

	if (NULL == alstate)
		return AUDIT_FAIL;

	if (NULL == alstate->decoder_events
		&& (0 == (alstate->flags & SSL_AL_FLAG_HANDSHAKE_DONE)))
		return AUDIT_SUCCESS;

	AuditSSLFin(alstate, direction);

	return AUDIT_SUCCESS;
}

int AuditSSLRegister(void);
int AuditSSLRegister(void)
{
	AuditLayer7Register(ALPROTO_TLS, AuditSSL);

	return 0;
}
