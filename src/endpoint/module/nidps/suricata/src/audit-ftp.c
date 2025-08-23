#include "suricata-common.h"
#include "app-layer-ftp.h"
#include "cmdtag.h"
#include "data_process.h"
#include "audit-layer7.h"
#include "data_deduplication.h"

#define FTP_PORT_LIST_MAX		128

struct FtpAuditData {
	uint8_t first_time[8];
	uint8_t src_port[2];
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t cmd;
	uint8_t ip_type;
	//src ip(variable-length. 4 or 16)
	//dst ip (variable-length. 4 or 16)
};

struct FtpDedupKey {
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t cmd;
	uint8_t ip_type;
	uint8_t src_ip[16];
	uint8_t dst_ip[16];
};

struct FtpDedupData {
	uint8_t first_time[8];
	uint8_t start_time[8];
	uint8_t end_time[8];
	uint16_t times;
	uint16_t dyn_port_num;
	uint16_t dyn_port_list[FTP_PORT_LIST_MAX];	
	uint16_t src_port_num;
	uint16_t src_port_list[FTP_PORT_LIST_MAX];	
};

static void AuditFtpDedupReset(struct FtpDedupData *fdd)
{
	if (NULL == fdd)
		return;

	*(uint64_t *)(fdd->start_time) = *(uint64_t *)(fdd->end_time);
	memset(fdd->end_time, 0, sizeof(fdd->end_time));

	fdd->times = 0;
	fdd->src_port_num = 0;
	fdd->dyn_port_num = 0;
}

static void FtpAuditDedupCallback(void *key, size_t klen, void *data, size_t dlen)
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
	struct FtpAuditData *fad = NULL;
	struct FtpDedupKey *fdk = (struct FtpDedupKey *)key;
	struct FtpDedupData *fdd = (struct FtpDedupData *)data;

	if (NULL == key || klen != sizeof(struct FtpDedupKey)
		|| NULL == data || dlen != sizeof(struct FtpDedupData))
		return;

	if (0 == fdd->times)
		return;

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_FTP_TAG; 
	out_l = (uint16_t *)(tl->len);
	data_len = sizeof(struct vs_msg_tl);

	fad = (struct FtpAuditData *)(&(audit_data[data_len]));
	utime = *(uint64_t *)(fdd->first_time);
	*(uint64_t *)(fad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 
	*(uint16_t *)(fad->src_port) = htons(fdd->src_port_list[0]); 
	*(uint16_t *)(fad->dst_port) = htons(*(uint16_t *)(fdk->dst_port));
	fad->trans_proto = fdk->trans_proto;
	fad->cmd = fdk->cmd;
	fad->ip_type = fdk->ip_type;
	data_len += sizeof(struct FtpAuditData);
	
	if (4 == fdk->ip_type)
		ip_len = 4;
	else
		ip_len = 16;
	
	memcpy(&(audit_data[data_len]), fdk->src_ip, ip_len);
	data_len += ip_len;

	memcpy(&(audit_data[data_len]), fdk->dst_ip, ip_len);
	data_len += ip_len;


	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_FTP_DEDUP_SUBTAG; 	
	in_l = (uint16_t *)(tl->len);
	data_len += sizeof(struct vs_msg_tl);
		
	pu8 = (uint8_t *)(&audit_data[data_len]);
	utime = *((uint64_t *)fdd->start_time);
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(fdd->start_time);
	in_len += sizeof(fdd->start_time);
	
	pu8 = (uint8_t *)(&audit_data[data_len]);
	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(fdd->end_time);
	in_len += sizeof(fdd->end_time);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	*((uint16_t *)pu8) = htons(fdd->times);
	data_len += sizeof(fdd->times);
	in_len += sizeof(fdd->times);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	*((uint16_t *)pu8) = htons(fdd->dyn_port_num);
	data_len += sizeof(fdd->dyn_port_num);
	in_len += sizeof(fdd->dyn_port_num);

	for (i = 0; i < fdd->dyn_port_num && i < FTP_PORT_LIST_MAX; i++) {
		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(fdd->dyn_port_list[i]);
		data_len += sizeof(uint16_t);
		in_len += sizeof(uint16_t);
	}

	pu8 = (uint8_t *)(&audit_data[data_len]);
	*((uint16_t *)pu8) = htons(fdd->src_port_num);
	data_len += sizeof(fdd->src_port_num);
	in_len += sizeof(fdd->src_port_num);
	
	for (i = 0; i < fdd->src_port_num && i < FTP_PORT_LIST_MAX; i++) {
		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(fdd->src_port_list[i]);
		data_len += sizeof(uint16_t);
		in_len += sizeof(uint16_t);
	}

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));
	*in_l = htons(in_len);	

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);
}

/* 0: send to vsoc */
static uint8_t AuditFtpDedup(struct FtpDedupKey dedup_key,
							uint16_t src_port, uint16_t dyn_port,
							struct FtpDedupData **rt_fdd, uint64_t *first_time)
{
	int i = 0;
	uint64_t utime = 0;
	struct timeval time;
	uint8_t port_cache_flag = 1;
	void *value = NULL;
	struct FtpDedupData *fdd = NULL;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	value = data_dedup_ht_get((void *)(&dedup_key), sizeof(struct FtpDedupKey));
	if (NULL == value) {
		value = data_dedup_malloc(sizeof(struct FtpDedupData), FtpAuditDedupCallback);
		if (NULL == value)
			return 0;

		fdd = (struct FtpDedupData *)value;
		fdd->src_port_num = 0;
		fdd->dyn_port_num = 0;
		fdd->times = 0;

		*(uint64_t *)(fdd->start_time) = utime;
		*(uint64_t *)(fdd->first_time) = utime;
		*first_time = utime;
		
		data_dedup_ht_set((void *)(&dedup_key), sizeof(struct FtpDedupKey),
							value, sizeof(struct FtpDedupData));

		return 0;
	}

	data_dedup_active(value);

	fdd = (struct FtpDedupData *)value;
	/* AuditFtpDedupReset(). recount*/
	if (0 == *(uint64_t *)(fdd->start_time)) {
		*(uint64_t *)(fdd->start_time) = utime;
		*first_time = *(uint64_t *)(fdd->first_time);
		return 0;
	}

	fdd->times += 1;

	*first_time = *(uint64_t *)(fdd->first_time);
	if (fdd->src_port_num < FTP_PORT_LIST_MAX) {
		port_cache_flag = 1;
		for (i = 0; i < fdd->src_port_num; i++) {
			if (src_port == fdd->src_port_list[i]) {
				port_cache_flag = 0;
				break;
			}
		}
	
		if (port_cache_flag) {	
			fdd->src_port_list[fdd->src_port_num] = src_port;
			fdd->src_port_num += 1;
		}
	}

	if (dyn_port > 0 && fdd->dyn_port_num < FTP_PORT_LIST_MAX) {
		port_cache_flag = 1;
		
		for (i = 0; i < fdd->dyn_port_num; i++) {
			if (dyn_port == fdd->dyn_port_list[i]) {
				port_cache_flag = 0;
				break;
			}
		}
	
		if (port_cache_flag) {	
			fdd->dyn_port_list[fdd->dyn_port_num] = dyn_port;
			fdd->dyn_port_num += 1;
		}
	}
	
	*rt_fdd = fdd;
	if (utime > (*(uint64_t *)(fdd->start_time) + AUDIT_LAYER7_SEND_INTERVAL*1000)) {
		*(uint64_t *)(fdd->end_time) = utime;
		return 0;
	} else {
		return 1;
	}

	return 1;
}

static int AuditFtp(Flow *f, const int direction, const uint8_t *input, uint32_t input_len)
{
	uint16_t i = 0;	
	uint64_t utime = 0;
	struct timeval time;
    FtpState *state = f->alstate;
	uint8_t audit_data[1024] = {0};
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_l = NULL;
	struct FtpAuditData *fad = NULL;
	uint16_t data_len = 0;
	uint16_t ip_len = 0;
	struct FtpDedupKey fdk;
	struct FtpDedupData *fdd = NULL;
	uint8_t *pu8 = NULL;
	uint16_t *psub_l = NULL;
	uint16_t sub_len = 0;

    if (NULL == f
		|| NULL == state)
        return AUDIT_FAIL;

	if (FTP_COMMAND_USER == state->command) {
		
		/* ignore to client. response pkt */
		if (direction)
			return AUDIT_SUCCESS;

	} else if (FTP_COMMAND_PORT == state->command
				|| FTP_COMMAND_PASV == state->command) {
		
		/* audit dyn port from response pkt */
		/* ignore to server. request pkt 
		 * dyn port in response pkt
		 */
		if (0 == direction)
			return AUDIT_SUCCESS;
	} else if (FTP_COMMAND_STOR == state->command
				|| FTP_COMMAND_STOU == state->command
				|| FTP_COMMAND_RETR == state->command) {
		/* file upload: FTP_COMMAND_STOR/FTP_COMMAND_STOU
		 * file download: FTP_COMMAND_RETR 
		 * ignore to client. response pkt */
		if (direction)
			return AUDIT_SUCCESS;
	} else {
		return AUDIT_SUCCESS;
	}

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_FTP_TAG; 
	out_l = (uint16_t *)(tl->len);
	
	fad = (struct FtpAuditData *)(&(audit_data[sizeof(struct vs_msg_tl)]));
	*(uint16_t *)(fad->src_port) = htons(f->sp); 
	*(uint16_t *)(fad->dst_port) = htons(f->dp);
	fad->trans_proto = f->proto;

	fad->cmd = state->command;
	
	data_len = sizeof(struct vs_msg_tl) + sizeof(struct FtpAuditData);	

	if (f->flags & FLOW_IPV4) {
		fad->ip_type = 4;
		ip_len = 4;	
	} else {
		fad->ip_type = 6;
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
	
	memset(&fdk, 0, sizeof(struct FtpDedupKey));
	*(uint16_t *)(fdk.dst_port) = f->dp;
	fdk.trans_proto = f->proto;
	fdk.cmd = fad->cmd;
	fdk.ip_type = fad->ip_type;
	memcpy(fdk.src_ip, f->src.addr_data8, ip_len);
	memcpy(fdk.dst_ip, f->src.addr_data8, ip_len);
	if (AuditFtpDedup(fdk, f->sp, state->dyn_port, &fdd, &utime))
		return AUDIT_SUCCESS;

	if (0 == utime) {
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
	}

	*(uint64_t *)(fad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 

	if (fdd) {
		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_FTP_DEDUP_SUBTAG;
		psub_l = (uint16_t *)tl->len;	
		data_len += sizeof(struct vs_msg_tl);
			
		pu8 = (uint8_t *)(&audit_data[data_len]);
		utime = *((uint64_t *)fdd->start_time);
		*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
		data_len += sizeof(fdd->start_time);
		sub_len += sizeof(fdd->start_time);	
	
		pu8 = (uint8_t *)(&audit_data[data_len]);
		utime = *((uint64_t *)fdd->end_time);
		*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
		data_len += sizeof(fdd->end_time);
		sub_len += sizeof(fdd->end_time);	

		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(fdd->times);
		data_len += sizeof(fdd->times);
		sub_len += sizeof(fdd->times);	

		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(fdd->dyn_port_num);
		data_len += sizeof(fdd->dyn_port_num);
		sub_len += sizeof(fdd->dyn_port_num);	

		for (i = 0; i < fdd->dyn_port_num && i < FTP_PORT_LIST_MAX; i++) {
			pu8 = (uint8_t *)(&audit_data[data_len]);
			*((uint16_t *)pu8) = htons(fdd->dyn_port_list[i]);
			data_len += sizeof(uint16_t);
			sub_len += sizeof(uint16_t);	
		}

		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(fdd->src_port_num);
		data_len += sizeof(fdd->src_port_num);
		
		for (i = 0; i < fdd->src_port_num && i < FTP_PORT_LIST_MAX; i++) {
			pu8 = (uint8_t *)(&audit_data[data_len]);
			*((uint16_t *)pu8) = htons(fdd->src_port_list[i]);
			data_len += sizeof(uint16_t);
			sub_len += sizeof(uint16_t);	
		}

		*psub_l = htons(sub_len);

		AuditFtpDedupReset(fdd);
	}

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);

	return AUDIT_SUCCESS;
}

int AuditFtpRegister(void);
int AuditFtpRegister(void)
{
	AuditLayer7Register(ALPROTO_FTP, AuditFtp);

	return AUDIT_SUCCESS;
}
