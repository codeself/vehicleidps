#define _GNU_SOURCE
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "suricata-common.h"
#include "debug.h"
#include "detect.h"
#include "flow.h"
#include "conf.h"
#include "decode.h"
#include "soc-alert.h"
#include "data_process.h"
#include "cmdtag.h"
#include "data_deduplication.h"

#define NIDPS_ALERT_DATA_MAX_LEN 2048

static void NidpsAlertDataDedupCallback(void *key, size_t klen, void *data, size_t dlen)
{
	int i = 0;
	uint64_t utime = 0;
	uint16_t *out_l = NULL;
	struct vs_msg_tl *tl = NULL;
	uint16_t data_len = 0;
	uint16_t sub_data_len = 0;
	uint8_t alert_data[NIDPS_ALERT_DATA_MAX_LEN] = {0};
	struct NidpsAlert *na = NULL;
	struct NidpsAlertDedupData *nadd = (struct NidpsAlertDedupData *)data;
	struct NidpsAlertDedupKey *nadk = (struct NidpsAlertDedupKey *)key;

	if (NULL == key
		|| klen != sizeof(struct NidpsAlertDedupKey)
		|| NULL == data
		|| dlen != sizeof(struct NidpsAlertDedupData))
		return;

	if (0 == nadd->times)
		return;
	
	tl = (struct vs_msg_tl *)alert_data;
	tl->tag = NIDPS_EVENT_TAG;
	out_l = (uint16_t *)(tl->len);
	data_len += sizeof(struct vs_msg_tl);

	na = (struct NidpsAlert *)(&alert_data[data_len]);
	utime = *(uint64_t *)(nadd->first_time); 
	*(uint64_t *)(na->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
	*(uint16_t *)(na->layer3_type) = *(uint16_t *)(nadk->layer3_type);
	na->layer4_type = nadk->layer4_type;
	*(uint16_t *)(na->src_port) = *(uint16_t *)(nadd->src_ip_port_list[0].port);
	*(uint16_t *)(na->dst_port) = *(uint16_t *)(nadk->dst_ip_port.port);
	na->ip_type = nadk->ip_type;
	data_len += sizeof(struct NidpsAlert);
	if (4 == na->ip_type) {
		memcpy((void *)(&alert_data[data_len]), nadd->src_ip_port_list[0].ip, 4);
		data_len += 4;

		memcpy((void *)(&alert_data[data_len]), nadk->dst_ip_port.ip, 4);
		data_len += 4;
	} else {
		memcpy((void *)(&alert_data[data_len]), nadd->src_ip_port_list[0].ip, 16);
		data_len += 16;

		memcpy((void *)(&alert_data[data_len]), nadk->dst_ip_port.ip, 16);
		data_len += 16;
	}

	tl = (struct vs_msg_tl *)(&alert_data[data_len]);
	tl->tag = NIDPS_EVENT_SCID_SUBTAG;
	*(uint16_t *)(tl->len) = htons(1 + sizeof(struct NidpsAlertSCId) * nadk->scid_num); 
	data_len += sizeof(struct vs_msg_tl);

	alert_data[data_len] = nadk->scid_num;
	data_len += 1;

	for (i = 0; i < nadk->scid_num && i < NIDPS_ALERT_MAX_16; i++) {
		*(uint32_t *)(&alert_data[data_len]) = *(uint32_t *)(nadk->scid[i].sid);
		data_len += 4;

		*(uint16_t *)(&alert_data[data_len]) = *(uint16_t *)(nadk->scid[i].class_id);
		data_len += 2;
	}

	tl = (struct vs_msg_tl *)(&alert_data[data_len]);
	tl->tag = NIDPS_EVENT_DEDUP_SUBTAG;
	data_len += sizeof(struct vs_msg_tl);
	
	utime = *(uint64_t *)(nadd->start_time);	
	*(uint64_t *)(&alert_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
	data_len += sizeof(uint64_t);
	sub_data_len += sizeof(uint64_t);

	utime = time(NULL);	
	*(uint64_t *)(&alert_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
	data_len += sizeof(uint64_t);
	sub_data_len += sizeof(uint64_t);

	*(uint16_t *)(&alert_data[data_len]) = htons(nadd->times);
	data_len += sizeof(uint16_t);
	sub_data_len += sizeof(uint16_t);
	
	*(uint16_t *)(&alert_data[data_len]) = htons(nadd->src_ip_port_num);
	data_len += sizeof(uint16_t);
	sub_data_len += sizeof(uint16_t);

	for (i = 0; i < nadd->src_ip_port_num && i < NIDPS_ALERT_MAX_32; i++) {
		*(uint16_t *)(&alert_data[data_len]) =
						htons(*(uint16_t *)(nadd->src_ip_port_list[i].port));
		data_len += sizeof(uint16_t);
		sub_data_len += sizeof(uint16_t);

		if (4 == na->ip_type) {
			memcpy((void *)(&alert_data[data_len]),
					(void *)(nadd->src_ip_port_list[i].ip), 4);
	
			data_len += 4;
			sub_data_len += 4;
		} else {
			memcpy((void *)(&alert_data[data_len]),
					(void *)(nadd->src_ip_port_list[i].ip), 16);
	
			data_len += 16;
			sub_data_len += 16;
		}
	}

	*(uint16_t *)(tl->len) = htons(sub_data_len);

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));

	if (data_len > 0)		
		send_process(NIDPS_EVENT_CMD, (char *)alert_data, data_len, 0);
}

static void NidpsAlertDataDedupReset(struct NidpsAlertDedupData *nadd)
{
	if (NULL == nadd)
		return;

	*(uint64_t *)(nadd->start_time) = *(uint64_t *)(nadd->end_time);
	memset(nadd->end_time, 0, sizeof(nadd->end_time));

	nadd->times = 0;
	nadd->src_ip_port_num = 0;
}

/* 0: send to vsoc */
static uint8_t NidpsAlertDataDedup(struct NidpsAlertDedupKey dedup_key,
									struct NidpsIpPort src_ip_port,
									struct NidpsAlertDedupData **rt_nadd,
									uint64_t *first_time)
{
	int i = 0;
	uint64_t utime = 0;
	uint8_t ip_port_cache_flag = 1;
	void *value = NULL;
	struct NidpsAlertDedupData *nadd = NULL;
	struct timeval time;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	value = data_dedup_ht_get((void *)(&dedup_key), sizeof(struct NidpsAlertDedupKey));
	if (NULL == value) {
		value = data_dedup_malloc(sizeof(struct NidpsAlertDedupData), NidpsAlertDataDedupCallback);
		if (NULL == value)
			return 0;

		nadd = (struct NidpsAlertDedupData *)value;
		nadd->src_ip_port_num = 0;
		nadd->times = 0;

		*(uint64_t *)(nadd->start_time) = utime;	
		*(uint64_t *)(nadd->first_time) = utime;
		*first_time = utime;
	
		data_dedup_ht_set((void *)(&dedup_key), sizeof(struct NidpsAlertDedupKey),
							value, sizeof(struct NidpsAlertDedupData));

		return 0;
	}

	data_dedup_active(value);

	nadd = (struct NidpsAlertDedupData *)value;
	nadd->times += 1;
	/* NidpsAlertDataDedupReset(). recount*/
	if (0 == *(uint64_t *)(nadd->start_time)) {
		*(uint64_t *)(nadd->start_time) = utime;
		*first_time = *(uint64_t *)(nadd->first_time);
		return 1;
	}

	*first_time = *(uint64_t *)(nadd->first_time);
	if (nadd->src_ip_port_num < NIDPS_ALERT_MAX_32) {
		
		for (i = 0; i < nadd->src_ip_port_num; i++) {
			if (0 == memcmp((void *)(&src_ip_port),
							(void *)(&nadd->src_ip_port_list[i]),
							sizeof(struct NidpsIpPort))) {
				ip_port_cache_flag = 0;
				break;
			}
		}
	
		if (ip_port_cache_flag) {
			memcpy((void *)(&nadd->src_ip_port_list[nadd->src_ip_port_num]),
					(void *)(&src_ip_port), sizeof(struct NidpsIpPort));	
			nadd->src_ip_port_num += 1;
		}
	}

	*rt_nadd = nadd;
	if (utime > (*(uint64_t *)(nadd->start_time) + NIDPS_ALERT_SEND_INTERVAL*1000)) {
		*(uint64_t *)(nadd->end_time) = utime;
		return 0;
	} else {
		return 1;
	}

	return 1;
}

int NidpsAlert(const Packet *p)
{
	int i = 0;
	uint64_t utime = 0;
	struct timeval time;
	uint16_t *out_l = NULL;
	struct vs_msg_tl *tl = NULL;
	const PacketAlert *pa = NULL;
	struct NidpsAlert *na = NULL;
	struct NidpsAlertDedupData *nadd = NULL;
	struct NidpsAlertDedupKey nadk;
	struct NidpsIpPort src_ip_port;
	uint8_t alert_data[NIDPS_ALERT_DATA_MAX_LEN] = {0};
	uint16_t data_len = 0;
	uint16_t sub_data_len = 0;
	
	if (NULL == p || p->alerts.cnt <= 0)
		return TM_ECODE_OK;

	tl = (struct vs_msg_tl *)alert_data;
	tl->tag = NIDPS_EVENT_TAG;
	out_l = (uint16_t *)(tl->len);

	data_len += sizeof(struct vs_msg_tl);
	na = (struct NidpsAlert *)(&alert_data[data_len]);
	if (p->ethh) {
		/* ipv4/ipv6/vlan/arp/...  is raw, dont htons */
		*(uint16_t *)(na->layer3_type) = p->ethh->eth_type;
	}
	
	/* tcp/udp/icmp */
	na->layer4_type = p->proto;

	/* src port/dst port/icmp type code */	
	if (p->tcph) {
		*(uint16_t *)(na->src_port) = p->tcph->th_sport;
		*(uint16_t *)(na->dst_port) = p->tcph->th_dport;	
	} else if (p->udph) {
		*(uint16_t *)(na->src_port) = p->udph->uh_sport;
		*(uint16_t *)(na->dst_port) = p->udph->uh_dport;	
	} else if (p->icmpv4h) {
		*(uint16_t *)(na->src_port) = htons(p->icmpv4h->type);
		*(uint16_t *)(na->dst_port) = htons(p->icmpv4h->code);
	} else if (p->icmpv6h) {
		*(uint16_t *)(na->src_port) = htons(p->icmpv6h->type);
		*(uint16_t *)(na->dst_port) = htons(p->icmpv6h->code);
	}

	data_len += sizeof(struct NidpsAlert);

	//dedup	
	memset(&nadk, 0, sizeof(struct NidpsAlertDedupKey));
	memset(&src_ip_port, 0, sizeof(struct NidpsIpPort));

	*(uint16_t *)(nadk.layer3_type) = *(uint16_t *)(na->layer3_type);
	nadk.layer4_type = na->layer4_type; 
	for (i = 0; i < p->alerts.cnt && i < NIDPS_ALERT_MAX_16; i++) {
		pa = &p->alerts.alerts[i];

		if (pa->s) {
			*(uint32_t *)(nadk.scid[nadk.scid_num].sid) = htonl(pa->s->id);
			*(uint16_t *)(nadk.scid[nadk.scid_num].class_id) = htons(pa->s->class_id);
			
			//only scid_num is host order, for: NidpsAlertDataDedupCallback()	
			nadk.scid_num += 1;
		}
	}

	if (p->ip4h) {
		nadk.ip_type = 4;
		na->ip_type = 4;
		
		*(uint32_t *)(&alert_data[data_len]) = p->ip4h->s_ip_src.s_addr;
		data_len += 4;
		*(uint32_t *)(&alert_data[data_len]) = p->ip4h->s_ip_dst.s_addr;		
		data_len += 4;

		*(uint16_t *)(nadk.dst_ip_port.port) = *(uint16_t *)(na->dst_port); 
		*(uint32_t *)(nadk.dst_ip_port.ip) = p->ip4h->s_ip_dst.s_addr;

		*(uint16_t *)(src_ip_port.port) = *(uint16_t *)(na->src_port);
		*(uint32_t *)(src_ip_port.ip) = p->ip4h->s_ip_src.s_addr;  
	} else {
		nadk.ip_type = 6;
		na->ip_type = 6;

		memcpy((void *)(&alert_data[data_len]), p->ip6h->s_ip6_src, 16);
		data_len += 16;
		memcpy((void *)(&alert_data[data_len]), p->ip6h->s_ip6_dst, 16);
		data_len += 16;

		*(uint16_t *)(nadk.dst_ip_port.port) = *(uint16_t *)(na->dst_port); 
		memcpy((void *)(nadk.dst_ip_port.ip), p->ip6h->s_ip6_dst, 16);

		*(uint16_t *)(src_ip_port.port) = *(uint16_t *)(na->src_port);
		memcpy((void *)(src_ip_port.ip), p->ip6h->s_ip6_src, 16);	
	}

	if (NidpsAlertDataDedup(nadk, src_ip_port, &nadd, &utime))
		return TM_ECODE_OK;
	
	if (0 == utime) {
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
	}

	*(uint64_t *)(na->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 
	
	tl = (struct vs_msg_tl *)(&alert_data[data_len]);
	tl->tag = NIDPS_EVENT_SCID_SUBTAG;
	*(uint16_t *)(tl->len) = htons(1 + sizeof(struct NidpsAlertSCId) * nadk.scid_num); 
	data_len += sizeof(struct vs_msg_tl);

	alert_data[data_len] = nadk.scid_num;
	data_len += 1;

	for (i = 0; i < nadk.scid_num && i < NIDPS_ALERT_MAX_16; i++) {
		*(uint32_t *)(&alert_data[data_len]) = *(uint32_t *)(nadk.scid[i].sid);
		data_len += 4;

		*(uint16_t *)(&alert_data[data_len]) = *(uint16_t *)(nadk.scid[i].class_id);
		data_len += 2;
	}

	if (nadd) {
		tl = (struct vs_msg_tl *)(&alert_data[data_len]);
		tl->tag = NIDPS_EVENT_DEDUP_SUBTAG;
		data_len += sizeof(struct vs_msg_tl);
		
		utime = *(uint64_t *)(nadd->start_time);	
		*(uint64_t *)(&alert_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
		data_len += sizeof(uint64_t);
		sub_data_len += sizeof(uint64_t);

		utime = *(uint64_t *)(nadd->end_time);	
		*(uint64_t *)(&alert_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
		data_len += sizeof(uint64_t);
		sub_data_len += sizeof(uint64_t);

		*(uint16_t *)(&alert_data[data_len]) = htons(nadd->times);
		data_len += sizeof(uint16_t);
		sub_data_len += sizeof(uint16_t);
		
		*(uint16_t *)(&alert_data[data_len]) = htons(nadd->src_ip_port_num);
		data_len += sizeof(uint16_t);
		sub_data_len += sizeof(uint16_t);

		for (i = 0; i < nadd->src_ip_port_num && i < NIDPS_ALERT_MAX_32; i++) {
			*(uint16_t *)(&alert_data[data_len]) =
							htons(*(uint16_t *)(nadd->src_ip_port_list[i].port));
			data_len += sizeof(uint16_t);
			sub_data_len += sizeof(uint16_t);

			if (4 == na->ip_type) {
				memcpy((void *)(&alert_data[data_len]),
						(void *)(nadd->src_ip_port_list[i].ip), 4);
	
				data_len += 4;
				sub_data_len += 4;
			} else {
				memcpy((void *)(&alert_data[data_len]),
						(void *)(nadd->src_ip_port_list[i].ip), 16);
	
				data_len += 16;
				sub_data_len += 16;
			}
		}

		*(uint16_t *)(tl->len) = htons(sub_data_len);

		NidpsAlertDataDedupReset(nadd);
	}

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));

	if (data_len > 0)		
		send_process(NIDPS_EVENT_CMD, (char *)alert_data, data_len, 0);

	return TM_ECODE_OK; 
}

int NidpsWhitelistAlert(const Packet *p)
{
	return TM_ECODE_OK;
}
