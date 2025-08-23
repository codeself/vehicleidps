#include "suricata-common.h"
#include "cmdtag.h"
#include "data_process.h"
#include "audit-layer7.h"
#include "app-layer-ssl.h"
#include "data_deduplication.h"

struct SshAuditData {
	uint8_t first_time[8];
	uint8_t src_port[2];
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t ip_type;
	//src ip(variable-length. 4 or 16)
	//dst ip (variable-length. 4 or 16)
	//tlv for client soft and version
	//tlv for server soft and version
};

#define AUDIT_SSH_SOFT_NAME_MAX_LEN				64
#define AUDIT_SSH_SOFT_VERSION_NAME_MAX_LEN		32
#define AUDIT_SSH_MAX_128						128
#define AUDIT_SSH_DATA_MAX_LEN					512

struct SshDedupKey {
	uint8_t dst_port[2];
	uint8_t trans_proto;
	uint8_t ip_type;
	uint8_t src_ip[16];
	uint8_t dst_ip[16];
};

struct SshDedupData {
	uint8_t first_time[8];
	uint8_t start_time[8];
	uint8_t end_time[8];
	uint16_t times;
	uint16_t src_port_num;
	uint16_t src_port_list[AUDIT_SSH_MAX_128];	
};

static void AuditSshDedupReset(struct SshDedupData *sshdd)
{
	if (NULL == sshdd)
		return;

	*(uint64_t *)(sshdd->start_time) = *(uint64_t *)(sshdd->end_time);
	memset(sshdd->end_time, 0, sizeof(sshdd->end_time));

	sshdd->times = 0;
	sshdd->src_port_num = 0;
}

static void AuditSshDedupCallback(void *key, size_t klen, void *data, size_t dlen)
{
	struct vs_msg_tl *tl = NULL;
	uint8_t audit_data[AUDIT_SSH_DATA_MAX_LEN] = {0};
	uint16_t *out_len = NULL;
	uint16_t data_len = 0;
	struct SshDedupKey *sshdk = (struct SshDedupKey *)key;
	struct SshDedupData *sshdd = (struct SshDedupData *)data;
	struct SshAuditData *sshad = NULL;
	uint64_t utime = 0;
	uint16_t spi = 0;
	uint16_t *sub_len = NULL;
	
	if (NULL == key || klen != sizeof(struct SshDedupKey)
		|| NULL == data || dlen != sizeof(struct SshDedupData))
		return;
	
	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_SSH_TAG; 
	out_len = (uint16_t *)(tl->len);
	data_len += sizeof(struct vs_msg_tl);

	sshad = (struct SshAuditData *)(&audit_data[data_len]);
	
	utime = *(uint64_t *)(sshdd->first_time);
	*(uint64_t *)(sshad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);

	*(uint16_t *)(sshad->src_port) = htons(sshdd->src_port_list[0]);
	*(uint16_t *)(sshad->dst_port) = htons(*(uint16_t *)(sshdk->dst_port));
	sshad->trans_proto = sshdk->trans_proto;
	sshad->ip_type = sshdk->ip_type;
	
	data_len += sizeof(struct SshAuditData);
	if (4 == sshdk->ip_type) {
		memcpy(&audit_data[data_len], sshdk->src_ip, 4);
		data_len += 4;

		memcpy(&audit_data[data_len], sshdk->dst_ip, 4);
		data_len += 4;
	} else {
		memcpy(&audit_data[data_len], sshdk->src_ip, 16);
		data_len += 16;

		memcpy(&audit_data[data_len], sshdk->dst_ip, 16);
		data_len += 16;
	}
 
	//AUDIT_SSH_DEDUP_SUBTAG
	tl = (struct vs_msg_tl *)(&audit_data[data_len]);
	tl->tag = AUDIT_SSH_DEDUP_SUBTAG; 
	sub_len = (uint16_t *)(tl->len);
	*sub_len = 0;
	data_len += sizeof(struct vs_msg_tl);
	
	utime = *(uint64_t *)(sshdd->start_time);
	*(uint64_t *)(&audit_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
	data_len += sizeof(sshdd->start_time);
	*sub_len += sizeof(sshdd->start_time);

	utime = *(uint64_t *)(sshdd->end_time);
	*(uint64_t *)(&audit_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
	data_len += sizeof(sshdd->end_time);
	*sub_len += sizeof(sshdd->end_time);

	*(uint16_t *)(&audit_data[data_len]) = htons(sshdd->times);
	data_len += sizeof(uint16_t);
	*sub_len += sizeof(uint16_t);

	*(uint16_t *)(&audit_data[data_len]) = htons(sshdd->src_port_num);
	data_len += sizeof(uint16_t);
	*sub_len += sizeof(uint16_t);

	for (spi = 0; spi < AUDIT_SSH_MAX_128 && spi < sshdd->src_port_num; spi++) {
		*(uint16_t *)(&audit_data[data_len]) = htons(sshdd->src_port_list[spi]);
		data_len += sizeof(uint16_t);
		*sub_len += sizeof(uint16_t);
	}

	*sub_len = htons(*sub_len);

	*out_len = htons(data_len - sizeof(struct vs_msg_tl));
	
	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);
}

static uint8_t AuditSshDedup(struct SshDedupKey dedup_key, uint16_t src_port,
							struct SshDedupData **rt_sshdd, uint64_t *first_time)
{
	int i = 0;
	uint64_t utime = 0;
	uint8_t port_cache_flag = 1;
	void *value = NULL;
	struct SshDedupData *sshdd = NULL;
	struct timeval time;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	value = data_dedup_ht_get((void *)(&dedup_key), sizeof(struct SshDedupKey));
	if (NULL == value) {
		value = data_dedup_malloc(sizeof(struct SshDedupData), AuditSshDedupCallback);
		if (NULL == value)
			return 0;

		sshdd = (struct SshDedupData *)value;
		sshdd->src_port_num = 0;
		sshdd->times = 0;

		*(uint64_t *)(sshdd->start_time) = utime;	
		*(uint64_t *)(sshdd->first_time) = utime;
		*first_time = utime;
	
		data_dedup_ht_set((void *)(&dedup_key), sizeof(struct SshDedupKey),
							value, sizeof(struct SshDedupData));

		return 0;
	}

	data_dedup_active(value);

	sshdd = (struct SshDedupData *)value;
	/* AuditSslDedupReset(). recount*/
	if (0 == *(uint64_t *)(sshdd->start_time)) {
		*(uint64_t *)(sshdd->start_time) = utime;
		*first_time = *(uint64_t *)(sshdd->first_time);
		return 0;
	}

	sshdd->times += 1;

	*first_time = *(uint64_t *)(sshdd->first_time);
	if (sshdd->src_port_num < AUDIT_SSH_MAX_128) {
		
		for (i = 0; i < sshdd->src_port_num; i++) {
			if (src_port == sshdd->src_port_list[i]) {
				port_cache_flag = 0;
				break;
			}
		}
	
		if (port_cache_flag) {	
			sshdd->src_port_list[sshdd->src_port_num] = src_port;
			sshdd->src_port_num += 1;
		}
	}

	*rt_sshdd = sshdd;
	if (utime > (*(uint64_t *)(sshdd->start_time) + AUDIT_LAYER7_SEND_INTERVAL*1000)) {
		*(uint64_t *)(sshdd->end_time) = utime;
		return 0;
	} else {
		return 1;
	}

	return 1;
}

static int AuditSSH(Flow *f, const int direction, const uint8_t *input, uint32_t input_len)
{
	void *tx = NULL;
	const uint8_t *client_sw = NULL;
    const uint8_t *server_sw = NULL;
    const uint8_t *client_sw_ver = NULL;
    const uint8_t *server_sw_ver = NULL;
    uint32_t csw_len = 0;
    uint32_t ssw_len = 0;
    uint32_t cswv_len = 0;
    uint32_t sswv_len = 0;
	uint8_t audit_data[512] = {0};
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_len = NULL;
	uint16_t *sub_len = NULL;
	uint16_t sub_data_len = 0;
	uint16_t data_len = 0;
	uint16_t ip_len = 0;
	struct SshAuditData *sshad = NULL;
	struct SshDedupKey sshdk;
	struct SshDedupData *sshdd = NULL;
	uint64_t utime = 0;
	struct timeval time;
	uint16_t spi = 0;

	if (NULL == f->alstate || f->audit_send)
		return AUDIT_FAIL;

    tx = rs_ssh_state_get_tx(f->alstate, 0); 
    if (NULL == tx)
        return AUDIT_FAIL;

	/* usage see: app-layer-ssh.c SSHParserTest11() */
    if ((rs_ssh_tx_get_flags(tx, STREAM_TOCLIENT) != SshStateFinished)
        || (rs_ssh_tx_get_flags(tx, STREAM_TOSERVER) != SshStateFinished))
        return AUDIT_FAIL;

    if (rs_ssh_tx_get_protocol(tx, &client_sw_ver, &cswv_len, STREAM_TOSERVER) != 1) {
        client_sw_ver = NULL;
        cswv_len = 0;
    }
    
    if (rs_ssh_tx_get_protocol(tx, &server_sw_ver, &sswv_len, STREAM_TOCLIENT) != 1) {
        server_sw_ver = NULL;
        sswv_len = 0;
    }

    if (rs_ssh_tx_get_software(tx, &client_sw, &csw_len, STREAM_TOSERVER) != 1) {
        client_sw = NULL;
        csw_len = 0;
    }

    if (rs_ssh_tx_get_software(tx, &server_sw, &ssw_len, STREAM_TOCLIENT) != 1) {
        server_sw = NULL;
        ssw_len = 0;
    }
	
	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_SSH_TAG; 
	out_len = (uint16_t *)(tl->len);
	
	sshad = (struct SshAuditData *)(&audit_data[sizeof(struct vs_msg_tl)]);
	*(uint16_t *)(sshad->src_port) = htons(f->sp); 
	*(uint16_t *)(sshad->dst_port) = htons(f->dp);
	sshad->trans_proto = f->proto;

	data_len = sizeof(struct vs_msg_tl) + sizeof(struct SshAuditData);
	
	if (f->flags & FLOW_IPV4) {
		sshad->ip_type = 4;
		ip_len = 4;	
	} else {
		sshad->ip_type = 6;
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

	/* AUDIT_SSH_CLIENT_SOFT_SUBTAG and AUDIT_SSH_CLIENT_SVER_SUBTAG*/
	if (client_sw) {
		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_SSH_CLIENT_SOFT_SUBTAG; 
		sub_len = (uint16_t *)(tl->len);

		if (csw_len > AUDIT_SSH_SOFT_NAME_MAX_LEN)
			sub_data_len = AUDIT_SSH_SOFT_NAME_MAX_LEN;
		else
			sub_data_len = csw_len;

		*sub_len = htons(sub_data_len);

		data_len += sizeof(struct vs_msg_tl);	
		memcpy((void *)(&audit_data[data_len]), client_sw, sub_data_len);

		data_len += sub_data_len;	

		if (client_sw_ver) {
			tl = (struct vs_msg_tl *)(&audit_data[data_len]);
			tl->tag = AUDIT_SSH_CLIENT_SVER_SUBTAG; 
			sub_len = (uint16_t *)(tl->len);

			if (cswv_len > AUDIT_SSH_SOFT_VERSION_NAME_MAX_LEN)
				sub_data_len = AUDIT_SSH_SOFT_VERSION_NAME_MAX_LEN;
			else
				sub_data_len = cswv_len;
	
			*sub_len = htons(sub_data_len);

			data_len += sizeof(struct vs_msg_tl);	
			memcpy((void *)(&audit_data[data_len]), client_sw_ver, sub_data_len);

			data_len += sub_data_len;
		}
	}

	/* AUDIT_SSH_SERVER_SOFT_SUBTAG and AUDIT_SSH_SERVER_SVER_SUBTAG */
	if (server_sw) {
		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_SSH_SERVER_SOFT_SUBTAG; 
		sub_len = (uint16_t *)(tl->len);

		if (ssw_len > AUDIT_SSH_SOFT_NAME_MAX_LEN)
			sub_data_len = AUDIT_SSH_SOFT_NAME_MAX_LEN;
		else
			sub_data_len = ssw_len;

		*sub_len = htons(sub_data_len);

		data_len += sizeof(struct vs_msg_tl);	
		memcpy((void *)(&audit_data[data_len]), server_sw, sub_data_len);

		data_len += sub_data_len;	

		if (server_sw_ver) {
			tl = (struct vs_msg_tl *)(&audit_data[data_len]);
			tl->tag = AUDIT_SSH_SERVER_SVER_SUBTAG; 
			sub_len = (uint16_t *)(tl->len);

			if (sswv_len > AUDIT_SSH_SOFT_VERSION_NAME_MAX_LEN)
				sub_data_len = AUDIT_SSH_SOFT_VERSION_NAME_MAX_LEN;
			else
				sub_data_len = sswv_len;
	
			*sub_len = htons(sub_data_len);

			data_len += sizeof(struct vs_msg_tl);	
			memcpy((void *)(&audit_data[data_len]), server_sw_ver, sub_data_len);

			data_len += sub_data_len;
		}
	}

	memset(&sshdk, 0, sizeof(struct SshDedupKey));
	*(uint16_t *)(sshdk.dst_port) = f->dp;
	sshdk.trans_proto = f->proto;
	sshdk.ip_type = sshad->ip_type;
	memcpy(sshdk.src_ip,
			f->src.addr_data8, ip_len);
	memcpy(sshdk.dst_ip,
			f->dst.addr_data8, ip_len);

	if (AuditSshDedup(sshdk, f->sp, &sshdd, &utime)) {
		f->audit_send = 1;
		return AUDIT_SUCCESS;
	}

	if (0 == utime) {
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
	}

	*(uint64_t *)(sshad->first_time) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 

	/* AUDIT_SSH_DEDUP_SUBTAG */
	if (sshdd) {
		//AUDIT_SSH_DEDUP_SUBTAG
		tl = (struct vs_msg_tl *)(&audit_data[data_len]);
		tl->tag = AUDIT_SSH_DEDUP_SUBTAG; 
		sub_len = (uint16_t *)(tl->len);
		*sub_len = 0;
		data_len += sizeof(struct vs_msg_tl);
		
		utime = *(uint64_t *)(sshdd->start_time);
		*(uint64_t *)(&audit_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
		data_len += sizeof(sshdd->start_time);
		*sub_len += sizeof(sshdd->start_time);

		utime = *(uint64_t *)(sshdd->end_time);
		*(uint64_t *)(&audit_data[data_len]) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
		data_len += sizeof(sshdd->end_time);
		*sub_len += sizeof(sshdd->end_time);

		*(uint16_t *)(&audit_data[data_len]) = htons(sshdd->times);
		data_len += sizeof(uint16_t);
		*sub_len += sizeof(uint16_t);

		*(uint16_t *)(&audit_data[data_len]) = htons(sshdd->src_port_num);
		data_len += sizeof(uint16_t);
		*sub_len += sizeof(uint16_t);

		for (spi = 0; spi < AUDIT_SSH_MAX_128 && spi < sshdd->src_port_num; spi++) {
			*(uint16_t *)(&audit_data[data_len]) = htons(sshdd->src_port_list[spi]);
			data_len += sizeof(uint16_t);
			*sub_len += sizeof(uint16_t);
		}

		*sub_len = htons(*sub_len);
		AuditSshDedupReset(sshdd);
	}

	*out_len = htons(data_len - sizeof(struct vs_msg_tl));
	
	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);

	f->audit_send = 1;

	return AUDIT_SUCCESS;
}	

int AuditSSHRegister(void);
int AuditSSHRegister(void)
{
	AuditLayer7Register(ALPROTO_SSH, AuditSSH);

	return AUDIT_SUCCESS;
}
