#include "suricata-common.h"
#include "cmdtag.h"
#include "data_process.h"
#include "audit-layer7.h"
#include "data_deduplication.h"
#include "audit-layer7.h"
#include "rust.h"

#define NTP_AUDIT_MAX_LEN			128
#define NTP_PORT_LIST_MAX			16

struct NtpAuditData {
	uint8_t first_time[8];
	uint8_t src_port[2];
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t ip_type;
	//src ip(variable-length. 4 or 16)
	//dst ip (variable-length. 4 or 16)
	//tlv dedup data. Non-essential
};

struct NtpDedupKey {
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t ip_type;
	uint8_t src_ip[16];
	uint8_t dst_ip[16];
};

struct NtpDedupData {
	uint8_t first_time[8];
	uint8_t start_time[8];
	uint8_t end_time[8];
	uint16_t times;
	uint16_t src_port_num;
	uint16_t src_port_list[NTP_PORT_LIST_MAX];	
};

static void AuditNtpDedupReset(struct NtpDedupData *ndd)
{
	if (NULL == ndd)
		return;

	memset(ndd->end_time, 0, sizeof(ndd->end_time));

	ndd->times = 0;
	ndd->src_port_num = 0;
}

static void NtpAuditDedupCallback(void *key, size_t klen, void *data, size_t dlen)
{
	uint16_t i = 0;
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
	struct NtpAuditData *nad = NULL;
	struct NtpDedupKey *ndk = (struct NtpDedupKey *)key;
	struct NtpDedupData *ndd = (struct NtpDedupData *)data;

	if (NULL == key || klen != sizeof(struct NtpDedupKey)
		|| NULL == data || dlen != sizeof(struct NtpDedupData))
		return;

	if (0 == ndd->times)
		return;

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_NTP_TAG; 
	out_l = (uint16_t *)(tl->len);
	data_len = sizeof(struct vs_msg_tl);

	nad = (struct NtpAuditData *)(&(audit_data[data_len]));
	utime = *(uint64_t *)(ndd->first_time);
	*(uint64_t *)(nad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 
	*(uint16_t *)(nad->src_port) = htons(ndd->src_port_list[0]); 
	*(uint16_t *)(nad->dst_port) = htons(*(uint16_t *)(ndk->dst_port));
	nad->trans_proto = ndk->trans_proto;
	nad->ip_type = ndk->ip_type;
	data_len += sizeof(struct NtpAuditData);
	
	if (4 == ndk->ip_type)
		ip_len = 4;
	else
		ip_len = 16;
	
	memcpy(&(audit_data[data_len]), ndk->src_ip, ip_len);
	data_len += ip_len;

	memcpy(&(audit_data[data_len]), ndk->dst_ip, ip_len);
	data_len += ip_len;
		
	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_NTP_DEDUP_SUBTAG; 
	in_l = (uint16_t *)(tl->len);
	data_len += sizeof(struct vs_msg_tl);
		
	pu8 = (uint8_t *)(&audit_data[data_len]);
	utime = *((uint64_t *)ndd->start_time);
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(ndd->start_time);
	in_len += sizeof(ndd->start_time);
	
	pu8 = (uint8_t *)(&audit_data[data_len]);
	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(ndd->end_time);
	in_len += sizeof(ndd->end_time);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	*((uint16_t *)pu8) = htons(ndd->times);
	data_len += sizeof(ndd->times);
	in_len += sizeof(ndd->times);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	*((uint16_t *)pu8) = htons(ndd->src_port_num);
	data_len += sizeof(ndd->src_port_num);
	in_len += sizeof(ndd->src_port_num);
	
	for (i = 0; i < ndd->src_port_num && i < NTP_PORT_LIST_MAX; i++) {
		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(ndd->src_port_list[i]);
		data_len += sizeof(uint16_t);
		in_len += sizeof(uint16_t);
	}

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));
	*in_l = htons(in_len);	

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);
}

/* 0: send to vsoc */
static uint8_t AuditNtpDedup(struct NtpDedupKey dedup_key, uint16_t src_port,
							struct NtpDedupData **rt_ndd, uint64_t *first_time)
{
	int i = 0;
	uint64_t utime = 0;
	struct timeval time;
	uint8_t port_cache_flag = 1;
	void *value = NULL;
	struct NtpDedupData *ndd = NULL;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	value = data_dedup_ht_get((void *)(&dedup_key), sizeof(struct NtpDedupKey));
	if (NULL == value) {
		value = data_dedup_malloc(sizeof(struct NtpDedupData), NtpAuditDedupCallback);
		if (NULL == value)
			return 0;

		ndd = (struct NtpDedupData *)value;
		ndd->src_port_num = 0;
		ndd->times = 0;

		*(uint64_t *)(ndd->start_time) = utime;
		*(uint64_t *)(ndd->first_time) = utime;
		*first_time = utime;
		
		data_dedup_ht_set((void *)(&dedup_key), sizeof(struct NtpDedupKey),
							value, sizeof(struct NtpDedupData));

		return 0;
	}

	data_dedup_active(value);

	ndd = (struct NtpDedupData *)value;
	/* AuditNtpDedupReset(). recount*/
	if (0 == *(uint64_t *)(ndd->start_time)) {
		*(uint64_t *)(ndd->start_time) = utime;
		*first_time = *(uint64_t *)(ndd->first_time);
		return 0;
	}

	ndd->times += 1;

	*first_time = *(uint64_t *)(ndd->first_time);
	if (ndd->src_port_num < NTP_PORT_LIST_MAX) {
		port_cache_flag = 1;
		for (i = 0; i < ndd->src_port_num; i++) {
			if (src_port == ndd->src_port_list[i]) {
				port_cache_flag = 0;
				break;
			}
		}
	
		if (port_cache_flag) {	
			ndd->src_port_list[ndd->src_port_num] = src_port;
			ndd->src_port_num += 1;
		}
	}
	
	*rt_ndd = ndd;
	if (utime > (*(uint64_t *)(ndd->start_time) + AUDIT_LAYER7_SEND_INTERVAL*1000)) {
		*(uint64_t *)(ndd->end_time) = utime;
		return 0;
	} else {
		return 1;
	}

	return 1;
}

static int AuditNtp(Flow *f, const int direction, const uint8_t *input, uint32_t input_len)
{	
	uint16_t i = 0;	
	uint64_t utime = 0;
	struct timeval time;
	uint8_t audit_data[1024] = {0};
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_l = NULL;
	struct NtpAuditData *nad = NULL;
	uint16_t data_len = 0;
	uint16_t ip_len = 0;
	struct NtpDedupKey ndk;
	struct NtpDedupData *ndd = NULL;
	uint8_t *pu8 = NULL;
	uint16_t *in_l = NULL;
	uint16_t in_len = 0;

	/* to client */
	if (direction)
		return AUDIT_SUCCESS;

	if (NULL == f)
		return AUDIT_FAIL;

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_NTP_TAG; 
	out_l = (uint16_t *)(tl->len);
	data_len = sizeof(struct vs_msg_tl);
	
	nad = (struct NtpAuditData *)(&(audit_data[data_len]));
	*(uint16_t *)(nad->src_port) = htons(f->sp); 
	*(uint16_t *)(nad->dst_port) = htons(f->dp);
	nad->trans_proto = f->proto;
	data_len += sizeof(struct NtpAuditData);
	
	if (f->flags & FLOW_IPV4) {
		nad->ip_type = 4;
		ip_len = 4;	
	} else {
		nad->ip_type = 6;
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

	memset(&ndk, 0, sizeof(struct NtpDedupKey));
	*(uint16_t *)(ndk.dst_port) = f->dp;
	ndk.trans_proto = f->proto;
	ndk.ip_type = nad->ip_type;
	memcpy(ndk.src_ip, f->src.addr_data8, ip_len);
	memcpy(ndk.dst_ip, f->dst.addr_data8, ip_len);
	if (AuditNtpDedup(ndk, f->sp, &ndd, &utime))
		return AUDIT_SUCCESS;

	if (0 == utime) {
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
	}

	*(uint64_t *)(nad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 

	if (ndd) {
		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_NTP_DEDUP_SUBTAG; 
		in_l = (uint16_t *)(tl->len);
		data_len += sizeof(struct vs_msg_tl);
			
		pu8 = (uint8_t *)(&audit_data[data_len]);
		utime = *((uint64_t *)ndd->start_time);
		*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
		data_len += sizeof(ndd->start_time);
		in_len += sizeof(ndd->start_time);
		
		pu8 = (uint8_t *)(&audit_data[data_len]);
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
		*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
		data_len += sizeof(ndd->end_time);
		in_len += sizeof(ndd->end_time);

		*((uint64_t *)(ndd->start_time)) = utime;

		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(ndd->times);
		data_len += sizeof(ndd->times);
		in_len += sizeof(ndd->times);

		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(ndd->src_port_num);
		data_len += sizeof(ndd->src_port_num);
		in_len += sizeof(ndd->src_port_num);
		
		for (i = 0; i < ndd->src_port_num && i < NTP_PORT_LIST_MAX; i++) {
			pu8 = (uint8_t *)(&audit_data[data_len]);
			*((uint16_t *)pu8) = htons(ndd->src_port_list[i]);
			data_len += sizeof(uint16_t);
			in_len += sizeof(uint16_t);
		}

		*in_l = htons(in_len);	

		AuditNtpDedupReset(ndd);
	}

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));
	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);

	return AUDIT_SUCCESS;
}

int AuditNtpRegister(void);
int AuditNtpRegister(void)
{
	AuditLayer7Register(ALPROTO_NTP, AuditNtp);

	return AUDIT_SUCCESS;
}
