#include "suricata-common.h"
#include "cmdtag.h"
#include "data_process.h"
#include "audit-layer7.h"
#include "data_deduplication.h"
#include "audit-layer7.h"
#include "rust.h"
#include "rust-bindings.h"

#define DNS_AUDIT_HOST_MAX_LEN		128
#define DNS_PORT_LIST_MAX			16

struct DnsHeader {
	uint8_t transacion_id [2];
	uint8_t flags[2];
	uint8_t questions[2];
	uint8_t answer[2];
	uint8_t auth[2];
	uint8_t additional[2];
};

struct DnsAuditData {
	uint8_t first_time[8];
	uint8_t src_port[2];
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t ip_type;
	//src ip(variable-length. 4 or 16)
	//dst ip (variable-length. 4 or 16)
	//tlv host
	//tlv dedup data. Non-essential
};

struct DnsDedupKey {
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t ip_type;
	uint8_t src_ip[16];
	uint8_t dst_ip[16];
	uint8_t host[DNS_AUDIT_HOST_MAX_LEN];
};

struct DnsDedupData {
	uint8_t first_time[8];
	uint8_t start_time[8];
	uint8_t end_time[8];
	uint16_t times;
	uint16_t src_port_num;
	uint16_t src_port_list[DNS_PORT_LIST_MAX];	
};

static void AuditDnsDedupReset(struct DnsDedupData *ddd)
{
	if (NULL == ddd)
		return;

	memset(ddd->end_time, 0, sizeof(ddd->end_time));

	ddd->times = 0;
	ddd->src_port_num = 0;
}

static void DnsAuditDedupCallback(void *key, size_t klen, void *data, size_t dlen)
{
	uint16_t i = 0;
	uint16_t u16 = 0;
	uint8_t *pu8 = NULL;
	uint16_t ip_len = 0;
	uint64_t utime = 0;
	struct timeval time;
	uint16_t data_len = 0;
	uint8_t audit_data[1024] = {0};
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_l = NULL;
	uint16_t *in_l = NULL;
	uint16_t in_len = 0;
	struct DnsAuditData *dad = NULL;
	struct DnsDedupKey *ddk = (struct DnsDedupKey *)key;
	struct DnsDedupData *ddd = (struct DnsDedupData *)data;

	if (NULL == key || klen != sizeof(struct DnsDedupKey)
		|| NULL == data || dlen != sizeof(struct DnsDedupData))
		return;

	if (0 == ddd->times)
		return;

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_DNS_TAG; 
	out_l = (uint16_t *)(tl->len);
	data_len = sizeof(struct vs_msg_tl);

	dad = (struct DnsAuditData *)(&(audit_data[data_len]));
	utime = *(uint64_t *)(ddd->first_time);
	*(uint64_t *)(dad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 
	*(uint16_t *)(dad->src_port) = htons(ddd->src_port_list[0]); 
	*(uint16_t *)(dad->dst_port) = htons(*(uint16_t *)(ddk->dst_port));
	dad->trans_proto = ddk->trans_proto;
	dad->ip_type = ddk->ip_type;
	data_len += sizeof(struct DnsAuditData);
	
	if (4 == ddk->ip_type)
		ip_len = 4;
	else
		ip_len = 16;
	
	memcpy(&(audit_data[data_len]), ddk->src_ip, ip_len);
	data_len += ip_len;

	memcpy(&(audit_data[data_len]), ddk->dst_ip, ip_len);
	data_len += ip_len;

	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_DNS_HOST_SUBTAG; 
	u16 = (uint16_t)strlen((const char *)(ddk->host));
	if (u16 > DNS_AUDIT_HOST_MAX_LEN)
		u16 = DNS_AUDIT_HOST_MAX_LEN;	
	*(uint16_t *)(tl->len) = htons(u16);
	data_len += sizeof(struct vs_msg_tl);
	
	memcpy((void *)(&audit_data[data_len]),
			(void *)(ddk->host), u16);
	data_len += u16;
	
	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_DNS_DEDUP_SUBTAG; 
	in_l = (uint16_t *)(tl->len);
	data_len += sizeof(struct vs_msg_tl);
		
	pu8 = (uint8_t *)(&audit_data[data_len]);
	utime = *((uint64_t *)ddd->start_time);
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(ddd->start_time);
	in_len += sizeof(ddd->start_time);
	
	pu8 = (uint8_t *)(&audit_data[data_len]);
	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(ddd->end_time);
	in_len += sizeof(ddd->end_time);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	*((uint16_t *)pu8) = htons(ddd->times);
	data_len += sizeof(ddd->times);
	in_len += sizeof(ddd->times);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	*((uint16_t *)pu8) = htons(ddd->src_port_num);
	data_len += sizeof(ddd->src_port_num);
	in_len += sizeof(ddd->src_port_num);
	
	for (i = 0; i < ddd->src_port_num && i < DNS_PORT_LIST_MAX; i++) {
		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(ddd->src_port_list[i]);
		data_len += sizeof(uint16_t);
		in_len += sizeof(uint16_t);
	}

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));
	*in_l = htons(in_len);	

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);
}

/* 0: send to vsoc */
static uint8_t AuditDnsDedup(struct DnsDedupKey dedup_key, uint16_t src_port,
							struct DnsDedupData **rt_ddd, uint64_t *first_time)
{
	int i = 0;
	uint64_t utime = 0;
	struct timeval time;
	uint8_t port_cache_flag = 1;
	void *value = NULL;
	struct DnsDedupData *ddd = NULL;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	value = data_dedup_ht_get((void *)(&dedup_key), sizeof(struct DnsDedupKey));
	if (NULL == value) {
		value = data_dedup_malloc(sizeof(struct DnsDedupData), DnsAuditDedupCallback);
		if (NULL == value)
			return 0;

		ddd = (struct DnsDedupData *)value;
		ddd->src_port_num = 0;
		ddd->times = 0;

		*(uint64_t *)(ddd->start_time) = utime;
		*(uint64_t *)(ddd->first_time) = utime;
		*first_time = utime;
		
		data_dedup_ht_set((void *)(&dedup_key), sizeof(struct DnsDedupKey),
							value, sizeof(struct DnsDedupData));

		return 0;
	}

	data_dedup_active(value);

	ddd = (struct DnsDedupData *)value;
	/* AuditDnsDedupReset(). recount*/
	if (0 == *(uint64_t *)(ddd->start_time)) {
		*(uint64_t *)(ddd->start_time) = utime;
		*first_time = *(uint64_t *)(ddd->first_time);
		return 0;
	}

	ddd->times += 1;

	*first_time = *(uint64_t *)(ddd->first_time);
	if (ddd->src_port_num < DNS_PORT_LIST_MAX) {
		port_cache_flag = 1;
		for (i = 0; i < ddd->src_port_num; i++) {
			if (src_port == ddd->src_port_list[i]) {
				port_cache_flag = 0;
				break;
			}
		}
	
		if (port_cache_flag) {	
			ddd->src_port_list[ddd->src_port_num] = src_port;
			ddd->src_port_num += 1;
		}
	}
	
	*rt_ddd = ddd;
	if (utime > (*(uint64_t *)(ddd->start_time) + AUDIT_LAYER7_SEND_INTERVAL*1000)) {
		*(uint64_t *)(ddd->end_time) = utime;
		return 0;
	} else {
		return 1;
	}

	return 1;
}

static int AuditDns(Flow *f, const int direction, const uint8_t *input, uint32_t input_len)
{
	uint8_t *qname = NULL;
	uint16_t i = 0;	
	uint64_t utime = 0;
	struct timeval time;
	uint8_t audit_data[1024] = {0};
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_l = NULL;
	struct DnsAuditData *dad = NULL;
	uint16_t data_len = 0;
	uint16_t ip_len = 0;
	struct DnsDedupKey ddk;
	struct DnsDedupData *ddd = NULL;
	uint8_t *pu8 = NULL;
	uint16_t *in_l = NULL;
	uint16_t in_len = 0;
	uint16_t u16 = 0;
	char host[DNS_AUDIT_HOST_MAX_LEN] = {0};
	size_t host_len = 0;
	size_t qname_len = 0;
	struct DnsHeader *dns_header = NULL;

	/* to client */
	if (direction)
		return AUDIT_SUCCESS;

	if (NULL == f || NULL == f->alstate)
		return AUDIT_FAIL;

	if (NULL == input || input_len < sizeof(struct DnsHeader))
		return AUDIT_FAIL;

	dns_header = (struct DnsHeader *)input;
	if (1 == ntohs((uint16_t *)(dns_header->flags)))
		return AUDIT_SUCCESS;
	
	qname = (uint8_t *)input + sizeof(struct DnsHeader);
	qname_len = strlen((const char *)qname);

	/* qname format: 3www3abc3com*/	
	if (qname_len < DNS_AUDIT_HOST_MAX_LEN)
		memcpy(host, (qname + 1), qname_len -1);
	else 
		memcpy(host, (qname + 1), DNS_AUDIT_HOST_MAX_LEN - 1);

	host_len = strlen(host);
	for (i = 0; i < host_len; i++) {
		if (!(host[i] >= '0' && host[i] <= '9') &&
			!(host[i] >= 'A' && host[i] <= 'Z') &&
			!(host[i] >= 'a' && host[i] <= 'z'))
				host[i] = '.';
	}

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_DNS_TAG; 
	out_l = (uint16_t *)(tl->len);
	data_len = sizeof(struct vs_msg_tl);
	
	dad = (struct DnsAuditData *)(&(audit_data[data_len]));
	*(uint16_t *)(dad->src_port) = htons(f->sp); 
	*(uint16_t *)(dad->dst_port) = htons(f->dp);
	dad->trans_proto = f->proto;
	data_len += sizeof(struct DnsAuditData);
	
	if (f->flags & FLOW_IPV4) {
		dad->ip_type = 4;
		ip_len = 4;	
	} else {
		dad->ip_type = 6;
		ip_len = 16;
	}

	/* src ip */
	memcpy(&(audit_data[data_len]),
			f->src.addr_data8, ip_len);
	data_len += ip_len;

	/* dst ip */
	memcpy(&(audit_data[data_len]),
			f->dst.addr_data8, ip_len);
	data_len += ip_len;

	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_DNS_HOST_SUBTAG; 
	u16 = (uint16_t)host_len;
	if (u16 >= DNS_AUDIT_HOST_MAX_LEN)
		u16 = DNS_AUDIT_HOST_MAX_LEN - 1;	
	*(uint16_t *)(tl->len) = htons(u16);
	data_len += sizeof(struct vs_msg_tl);
	
	memcpy((void *)(&audit_data[data_len]),
			(void *)(host), u16);
	data_len += u16;

	memset(&ddk, 0, sizeof(struct DnsDedupKey));
	*(uint16_t *)(ddk.dst_port) = f->dp;
	ddk.trans_proto = f->proto;
	ddk.ip_type = dad->ip_type;
	memcpy(ddk.src_ip, f->src.addr_data8, ip_len);
	memcpy(ddk.dst_ip, f->dst.addr_data8, ip_len);
	memcpy((void *)(ddk.host), (void *)(host), u16);
	if (AuditDnsDedup(ddk, f->sp, &ddd, &utime))
		return AUDIT_SUCCESS;

	if (0 == utime) {
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
	}

	*(uint64_t *)(dad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 
	
	if (ddd) {
		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_DNS_DEDUP_SUBTAG; 
		in_l = (uint16_t *)(tl->len);
		data_len += sizeof(struct vs_msg_tl);
			
		pu8 = (uint8_t *)(&audit_data[data_len]);
		utime = *((uint64_t *)ddd->start_time);
		*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
		data_len += sizeof(ddd->start_time);
		in_len += sizeof(ddd->start_time);
		
		pu8 = (uint8_t *)(&audit_data[data_len]);
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
		*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
		data_len += sizeof(ddd->end_time);
		in_len += sizeof(ddd->end_time);

		*((uint64_t *)(ddd->start_time)) = utime;

		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(ddd->times);
		data_len += sizeof(ddd->times);
		in_len += sizeof(ddd->times);

		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(ddd->src_port_num);
		data_len += sizeof(ddd->src_port_num);
		in_len += sizeof(ddd->src_port_num);
		
		for (i = 0; i < ddd->src_port_num && i < DNS_PORT_LIST_MAX; i++) {
			pu8 = (uint8_t *)(&audit_data[data_len]);
			*((uint16_t *)pu8) = htons(ddd->src_port_list[i]);
			data_len += sizeof(uint16_t);
			in_len += sizeof(uint16_t);
		}

		*in_l = htons(in_len);	

		AuditDnsDedupReset(ddd);
	}

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));
	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);

	return AUDIT_SUCCESS;
}

int AuditDnsRegister(void);
int AuditDnsRegister(void)
{
	AuditLayer7Register(ALPROTO_DNS, AuditDns);

	return AUDIT_SUCCESS;
}
