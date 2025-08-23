#include "suricata-common.h"
#include "cmdtag.h"
#include "data_process.h"
#include "audit-layer7.h"
#include "app-layer-htp.h"
#include "data_deduplication.h"

struct HttpAuditData {
	uint8_t first_time[8];
	uint8_t src_port[2];
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t method;
	uint8_t http_ver;
	uint8_t ip_type;
	//src ip(variable-length. 4 or 16)
	//dst ip (variable-length. 4 or 16)
	//TLV AUDIT_HTTP_URL_SUBTAG (variable-length)
	//TLV AUDIT_HTTP_DEDUP_SUBTAG (variable-length)
};

/* http 0.9 */
#define AUDIT_HTTP_VER_09		1
/* http 1.0 */
#define AUDIT_HTTP_VER_10		2
/* http 1.1 */
#define AUDIT_HTTP_VER_11		3

#define AUDIT_HTTP_URL_MAX		128

struct HttpDataDedupKey {
	uint8_t src_ip[16];
	uint8_t dst_ip[16];
	uint8_t dst_port[2];
	uint8_t protocol;
	uint8_t url[AUDIT_HTTP_URL_MAX];
};

#define HDD_PORT_LIST_MAX	128
struct HttpDataDedup {
	uint8_t first_time[8];
	uint8_t start_time[8];
	uint8_t end_time[8];
	uint16_t times;
	uint8_t method;
	uint8_t http_ver;
	uint8_t ip_type;
	uint16_t src_port_num;
	uint16_t src_port_list[HDD_PORT_LIST_MAX];	
};

static void HttpAuditDataDedupCallback(void *key, size_t klen, void *data, size_t dlen)
{
	int i = 0;
	uint8_t *pu8 = NULL;
	uint64_t timestamp = 0;
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_t = NULL;
	uint16_t data_len = 0;
	uint8_t audit_data[512] = {0};
	uint16_t url_cache_len = 0;
	struct HttpAuditData *had = NULL;
	struct HttpDataDedupKey *hdk = (struct HttpDataDedupKey *)key;
	struct HttpDataDedup *hdd = (struct HttpDataDedup *)data;

	if (NULL == key || klen != sizeof(struct HttpDataDedupKey)
		|| NULL == data || dlen != sizeof(struct HttpDataDedup))
		return;

	if (0 == hdd->times)
		return;

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_HTTP_TAG; 
	out_t = (uint16_t *)(tl->len);

	data_len = sizeof(struct vs_msg_tl);
	
	had = (struct HttpAuditData *)(&audit_data[data_len]);
	timestamp = *(uint64_t *)(hdd->first_time);
	*(uint64_t *)(had->first_time) = (((uint64_t) htonl(timestamp)) << 32) + htonl(timestamp >> 32); 
	*(uint16_t *)(had->src_port) = htons(hdd->src_port_list[0]); 
	*(uint16_t *)(had->dst_port) = htons(*(uint16_t *)(hdk->dst_port));
	had->trans_proto = hdk->protocol;
	had->method = hdd->method;
	had->http_ver = hdd->http_ver;
	had->ip_type = hdd->ip_type;

	data_len += sizeof(struct HttpAuditData);
	if (4 == had->ip_type) {
		pu8 = &audit_data[data_len];
		memcpy(pu8, hdk->src_ip, 4);
		memcpy((pu8 + 4) , hdk->dst_ip, 4);

		data_len += 8;
	} else {
		pu8 = &audit_data[data_len];
		memcpy(pu8, hdk->src_ip, 16);
		memcpy((pu8 + 16) , hdk->dst_ip, 16);

		data_len += 32;	
	}


	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_HTTP_URL_SUBTAG;
	url_cache_len = strlen((const char *)hdk->url);
	*(uint16_t *)(tl->len) = htons(url_cache_len);
	data_len += sizeof(struct vs_msg_tl);
	
	memcpy(&audit_data[data_len], hdk->url, url_cache_len);
	data_len += url_cache_len;

	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_HTTP_DEDUP_SUBTAG;
	*(uint16_t *)(tl->len) = htons(8 + 8 + 2 + 2 + hdd->src_port_num*2); 

	data_len += sizeof(struct vs_msg_tl);
	
	timestamp = *(uint64_t *)(hdd->start_time);
	*(uint64_t *)(&audit_data[data_len]) = 
		(((uint64_t) htonl(timestamp)) << 32) + htonl(timestamp >> 32);	
	data_len += 8;

	timestamp = time(NULL);
	*(uint64_t *)(&audit_data[data_len]) = 
		(((uint64_t) htonl(timestamp)) << 32) + htonl(timestamp >> 32);	
	data_len += 8;

	*(uint16_t *)(&audit_data[data_len]) = htons(hdd->times);
	data_len += 2;

	*(uint16_t *)(&audit_data[data_len]) = htons(hdd->src_port_num);
	data_len += 2;

	for (i = 0; i < hdd->src_port_num; i++) {
		if (data_len >= sizeof(audit_data))
			break;

		*(uint16_t *)(&audit_data[data_len]) = htons(hdd->src_port_list[i]);
		data_len += 2;
	}
	
	*out_t = htons(data_len - sizeof(struct vs_msg_tl));

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);
}

static void AuditHttpDataDedupReset(struct HttpDataDedup *hdd)
{
	if (NULL == hdd)
		return;
	
	*(uint64_t *)(hdd->start_time) = *(uint64_t *)(hdd->end_time);
	memset(hdd->end_time, 0, sizeof(hdd->end_time));

	hdd->times = 0;
	hdd->src_port_num = 0;
}

/* 0: send to vsoc */
static uint8_t AuditHttpDataDedup(struct HttpDataDedupKey dedup_key,
									uint16_t src_port,
									struct HttpDataDedup **rt_hdd,
									uint8_t method, uint8_t http_ver,
									uint8_t ip_type, uint64_t *first_time)
{
	int i = 0;
	uint64_t utime = 0;
	uint8_t port_cache_flag = 1;
	void *value = NULL;
	struct HttpDataDedup *hdd = NULL;
	//time_t timestamp = time(NULL);
	struct timeval time;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	value = data_dedup_ht_get((void *)(&dedup_key), sizeof(struct HttpDataDedupKey));
	if (NULL == value) {
		value = data_dedup_malloc(sizeof(struct HttpDataDedup), HttpAuditDataDedupCallback);
		if (NULL == value)
			return 0;

		hdd = (struct HttpDataDedup *)value;
		hdd->src_port_num = 0;
		hdd->times = 0;

		*(uint64_t *)(hdd->start_time) = utime;	
		*(uint64_t *)(hdd->first_time) = utime;
		*first_time = utime;
	
		hdd->method = method;
		hdd->http_ver = http_ver;
		hdd->ip_type = ip_type;
	
		data_dedup_ht_set((void *)(&dedup_key), sizeof(struct HttpDataDedupKey),
							value, sizeof(struct HttpDataDedup));

		return 0;
	}

	data_dedup_active(value);

	hdd = (struct HttpDataDedup *)value;
	/* AuditHttpDataDedupReset(). recount*/
	if (0 == *(uint64_t *)(hdd->start_time)) {
		*(uint64_t *)(hdd->start_time) = utime;
		*first_time = *(uint64_t *)(hdd->first_time);
		return 0;
	}

	hdd->times += 1;

	*first_time = *(uint64_t *)(hdd->first_time);
	if (hdd->src_port_num < HDD_PORT_LIST_MAX) {
		
		for (i = 0; i < hdd->src_port_num; i++) {
			if (src_port == hdd->src_port_list[i]) {
				port_cache_flag = 0;
				break;
			}
		}
	
		if (port_cache_flag) {	
			hdd->src_port_list[hdd->src_port_num] = src_port;
			hdd->src_port_num += 1;
		}
	}

	*rt_hdd = hdd;
	if (utime > (*(uint64_t *)(hdd->start_time) + AUDIT_LAYER7_SEND_INTERVAL*1000)) {
		*(uint64_t *)(hdd->end_time) = utime;
		return 0;
	} else {
		return 1;
	}

	return 1;
}

extern void *HTPStateGetTx(void *alstate, uint64_t tx_id);
static int AuditHttp(Flow *f, const int direction, const uint8_t *input, uint32_t input_len)
{
	int i = 0;
	uint64_t utime = 0;
	struct timeval time;
	HtpState *htp_state =  NULL;
	htp_tx_t *tx = NULL;
	uint8_t audit_data[512] = {0};
	uint8_t url_cache[128] = {0};
	uint16_t url_cache_len = 0;
	unsigned char *uri = 0;
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_t = NULL;
	uint16_t data_len = 0;
	uint16_t ip_len = 0;
	struct HttpAuditData *had = NULL;
	HtpTxUserData *tx_ud = NULL;
	htp_header_t *h = NULL;
	char *host_key = NULL;
	char *host = NULL;
	size_t url_part_len = 0;
	size_t host_len = 0;
	size_t uri_len = 0;
	size_t head_line_num = 0;
	size_t index = 0;
	struct HttpDataDedupKey hdk;
	struct HttpDataDedup *hdd = NULL;
	uint64_t timestamp = 0;
	uint16_t remain_uri = 0;

	if (NULL == f || NULL == f->alstate || f->audit_send)
		return AUDIT_FAIL;

	memset(&hdk, 0, sizeof(struct HttpDataDedupKey));

	htp_state = (HtpState *)(f->alstate);
	tx = HTPStateGetTx(htp_state, 0);
	if (NULL == tx)
		return AUDIT_SUCCESS;

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_HTTP_TAG; 
	out_t = (uint16_t *)(tl->len);

	data_len = sizeof(struct vs_msg_tl);
	
	had = (struct HttpAuditData *)(&audit_data[data_len]);
	*(uint16_t *)(had->src_port) = htons(f->sp); 
	*(uint16_t *)(had->dst_port) = htons(f->dp);
	*(uint16_t *)(hdk.dst_port) = f->dp;
	had->trans_proto = f->proto;
	hdk.protocol = f->proto;	
	/* value see: HTP_M_POST */
	had->method = tx->request_method_number;
	if (HTP_PROTOCOL_0_9 == tx->request_protocol_number)
		had->http_ver = AUDIT_HTTP_VER_09; 
	else if (HTP_PROTOCOL_1_0 == tx->request_protocol_number)
		had->http_ver = AUDIT_HTTP_VER_10; 
	else if (HTP_PROTOCOL_1_1 == tx->request_protocol_number)
		had->http_ver = AUDIT_HTTP_VER_11;
	else 
		had->http_ver = 0; //unknown

	data_len += sizeof(struct HttpAuditData);

	if (f->flags & FLOW_IPV4) {
		had->ip_type = 4;
		ip_len = 4;	
	} else {
		had->ip_type = 6;
		ip_len = 16;
	}

	/* src ip */
	memcpy(&(audit_data[data_len]),
			f->src.addr_data8, ip_len);
	memcpy(hdk.src_ip, f->src.addr_data8, ip_len);
	data_len += ip_len;

	/* dst ip */
	memcpy(&(audit_data[data_len]),
			f->dst.addr_data8, ip_len);
	memcpy(hdk.dst_ip, f->dst.addr_data8, ip_len);
	data_len += ip_len;

	if (tx->request_headers)
		head_line_num = htp_table_size(tx->request_headers);

	if (head_line_num <= 0)
		return AUDIT_SUCCESS; 

	for (index = 0; index < head_line_num; index++) {
		h =  htp_table_get_index(tx->request_headers, index, NULL);	
		if (NULL == h)
			continue;

		/* host_key is head line prefix: GET/User-Agent/Host/Accept */
		host_key = bstr_util_strdup_to_c(h->name);
		if (NULL == host_key)
			continue;

		if (0 == strcmp(host_key, "Host")) { 
			host = bstr_util_strdup_to_c(h->value);

			break;
		}
	
		free(host_key);
	}

	if (NULL == host)
		return AUDIT_SUCCESS; 

	/* get host */
	url_part_len = strlen(host);
	if (url_part_len < sizeof(url_cache)) {
		snprintf((char *)url_cache, sizeof(url_cache), "%s", host);
		snprintf((char *)hdk.url, sizeof(hdk.url), "%s", host);
		
		host_len = url_part_len;
	}	
	free(host);

	/* get uri */
	tx_ud = (HtpTxUserData *)htp_tx_get_user_data(tx);
	if (tx_ud)
		uri = bstr_ptr(tx_ud->request_uri_normalized);

	if (uri) {
		//uri_len = strlen((const char *)uri);
		uri_len = bstr_len(tx_ud->request_uri_normalized);
		/* >= 2: ignor '/' uri */
		if ((uri_len >= 2) && (host_len < AUDIT_HTTP_URL_MAX)) {
			remain_uri = AUDIT_HTTP_URL_MAX - strlen((const char *)url_cache); 

			if (uri_len >= remain_uri) {
				memcpy((void *)(&url_cache[strlen((const char *)url_cache)]),
							uri, (remain_uri - 1));
			
				memcpy((void *)(&hdk.url[strlen((const char *)(hdk.url))]),
							uri, (remain_uri - 1));
			} else {

				memcpy((void *)(&url_cache[strlen((const char *)url_cache)]),
							uri, uri_len);

				memcpy((void *)(&hdk.url[strlen((const char *)(hdk.url))]),
							uri, uri_len);
			}
		}
	}

	if (AuditHttpDataDedup(hdk, f->sp, &hdd, had->method, had->http_ver, had->ip_type, &utime))
		return AUDIT_SUCCESS;

	if (0 == utime) {
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
	}

	*(uint64_t *)(had->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 

	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_HTTP_URL_SUBTAG;
	url_cache_len = strlen((const char *)url_cache);
	*(uint16_t *)(tl->len) = htons(url_cache_len);
	data_len += sizeof(struct vs_msg_tl);
	
	memcpy(&audit_data[data_len], url_cache, url_cache_len);
	data_len += url_cache_len;

	if (hdd) {	
		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_HTTP_DEDUP_SUBTAG;
		*(uint16_t *)(tl->len) = htons(8 + 8 + 2 + 2 + hdd->src_port_num*2); 

		data_len += sizeof(struct vs_msg_tl);

		timestamp = *(uint64_t *)(hdd->start_time);
		*(uint64_t *)(&audit_data[data_len]) = 
			(((uint64_t) htonl(timestamp)) << 32) + htonl(timestamp >> 32);	
		data_len += 8;

		timestamp = *(uint64_t *)(hdd->end_time);
		*(uint64_t *)(&audit_data[data_len]) = 
			(((uint64_t) htonl(timestamp)) << 32) + htonl(timestamp >> 32);	
		data_len += 8;

		*(uint16_t *)(&audit_data[data_len]) = htons(hdd->times);
		data_len += 2;

		*(uint16_t *)(&audit_data[data_len]) = htons(hdd->src_port_num);
		data_len += 2;

		for (i = 0; i < hdd->src_port_num; i++) {
			if (data_len >= sizeof(audit_data))
				break;

			*(uint16_t *)(&audit_data[data_len]) = htons(hdd->src_port_list[i]);
			data_len += 2;
		}
		
		AuditHttpDataDedupReset(hdd);
	}
	
	*out_t = htons(data_len - sizeof(struct vs_msg_tl));

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);

	f->audit_send = 1;	

	return AUDIT_SUCCESS;
}

int AuditHttpRegister(void);
int AuditHttpRegister(void)
{
	AuditLayer7Register(ALPROTO_HTTP, AuditHttp);

	return AUDIT_SUCCESS;
}
