#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

#include "comm.h"
#include "cmdtag.h"
#include "data_process.h"
#include "hashtable.h"
#include "vs_queue_mng.h"
#include "vs_audit_parse.h"

#if VS_TLS_OPENSSL
 #include <openssl/sha.h>
#else
 #include "sha256.h"
#endif

extern hashtable_t *vs_audit_ht();

static char vs_audit_pname_from_proc_pid(char *pid, char *out, size_t out_len)
{
	FILE *fp = NULL;	
	char proc_pid[64] = {0};
	char data_buff[1024] = {0};
	size_t data_len = 0;
	size_t read_size = 0;
	char *buff = NULL;	

	if (NULL == pid || NULL == out)
		return VS_ERR;

	snprintf(proc_pid, sizeof(proc_pid), "/proc/%s/cmdline", pid);

	fp = fopen(proc_pid, "r");
	if (NULL == fp)
		return VS_ERR;

	read_size = fread(data_buff, 1, (sizeof(data_buff)-1), fp);
	fclose(fp);
	data_len = strlen(data_buff);

	if (data_len <= out_len) {
		memcpy(out, data_buff, data_len);
	} else {
		buff = data_buff + (data_len - 1) - (out_len - 1);
		memcpy(out, buff, out_len);	
	}

	return VS_OK;	
}

static char vs_audit_sha256(uint8_t *data, size_t data_len, uint8_t digest[32])
{
#if VS_TLS_OPENSSL
	SHA256_CTX sha256;
 
    SHA256_Init(&sha256); 
    SHA256_Update(&sha256, data, data_len);  
    SHA256_Final(digest, &sha256);
#else
	mbedtls_sha256_context ctx;

	mbedtls_sha256_init(&ctx);
	if (mbedtls_sha256_starts(&ctx, 0))
		return VS_ERR; 

	if (mbedtls_sha256_update(&ctx, data, data_len))
		return VS_ERR; 

	if (mbedtls_sha256_finish(&ctx, digest))
		return VS_ERR; 

	mbedtls_sha256_free(&ctx);
#endif
	return VS_OK;
}

static char vs_audit_is_file_op(const char *key, char *fop)
{
	if (NULL == fop || NULL == key)
		return VS_ERR;

	if (strstr(key, RF_RULE_KEY))
		*fop = RF_OP;
	else if (strstr(key, WF_RULE_KEY))
		*fop = WF_OP;
	else if (strstr(key, EXE_RULE_KEY))
		*fop = EXE_OP;
	else if (strstr(key, ATT_RULE_KEY))
		*fop = ATT_OP;
	else
		return VS_ERR;

	return VS_OK;
}

void vs_audit_build_tlv(struct vs_msg_tl *tl, char *field, uint16_t *var_len)
{
	size_t field_len = 0;
	char *cp_point = NULL;

	if (NULL == tl || NULL == field || NULL == var_len)
		return;

	field_len = strlen(field);
	if (field_len <= VS_VAR_LEN_MAX) {
		*((uint16_t *)(tl->len)) = field_len;
		*((uint16_t *)(tl->len)) = htons(*((uint16_t *)(tl->len)));
		memcpy(((uint8_t *)(tl) + 3), field, field_len);

		*var_len += field_len + sizeof(struct vs_msg_tl);
	} else {
		cp_point = field + (field_len -1);
		cp_point = cp_point - (VS_VAR_LEN_MAX -1);
		memcpy(((uint8_t *)(tl) + 3), cp_point, VS_VAR_LEN_MAX);	
		
		*var_len += VS_VAR_LEN_MAX + sizeof(struct vs_msg_tl);
	}
}

void vs_audit_file(auparse_state_t *au, char fop)
{
	FILE *fp = NULL;
	const au_event_t *evt = NULL;
	char *field = NULL;
	size_t field_len = 0;
	char *cp_point = NULL;
	struct vs_audit_file_op *msg = NULL;
	uint64_t *u64 = NULL;
	uint32_t *u32 = NULL;
	uint16_t *u16 = NULL;
	uint64_t timestamp = 0;
	char buff[128] = {0};
	char buff1[512] = {0};
	uint8_t *u8 = NULL;
	size_t read_size = 0;
	struct vs_msg_tl *tl = NULL;
	hashtable_t *cht = vs_audit_ht();

	if (NULL == cht)
		return;

	evt = auparse_get_timestamp(au);
	if (NULL == evt)
		return;

	msg = malloc(sizeof(struct vs_audit_file_op) + VS_AUDIT_FOP_VAR_LEN_MAX);
	if (NULL == msg)
		return;
	memset(msg, 0, (sizeof(struct vs_audit_file_op) + VS_AUDIT_FOP_VAR_LEN_MAX));
	
	timestamp = evt->sec * 1000 + evt->milli;	
	u64 = (uint64_t *)(msg->timestamp);
	*u64 = timestamp;

	u32 = (uint32_t *)(msg->msg_id);
	*u32 = htonl(evt->serial);
	
	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "ses"));
	if (NULL == field)
		goto out;
	u32 = (uint32_t *)(msg->sess_id);
	*u32 = htonl(atol(field));

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "uid"));
	if (NULL == field)
		goto out;
	u32 = (uint32_t *)(msg->uid);
	*u32 = htonl(atol(field));

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "gid"));
	if (NULL == field)
		goto out;
	u32 = (uint32_t *)(msg->gid);
	*u32 = htonl(atol(field));

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "ppid"));
	if (NULL == field)
		goto out;
	memset(buff, 0, sizeof(buff));
	snprintf(buff, sizeof(buff), "/proc/%s/cmdline", field);
	fp = fopen(buff, "r");
	if (fp) {
		read_size = fread(buff1, 1, (sizeof(buff1)-1), fp);
		fclose(fp);
	}

	tl = (struct vs_msg_tl *)((uint8_t *)msg
			+ sizeof(struct vs_audit_file_op)
			+ *(uint16_t *)(msg->var_len));
	tl->tag = VS_AUDIT_FOP_PBIN_T;
	vs_audit_build_tlv(tl, buff1, (uint16_t *)(msg->var_len));

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "exe"));
	if (NULL == field)
		goto out;

	tl = (struct vs_msg_tl *)((uint8_t *)msg
			+ sizeof(struct vs_audit_file_op)
			+ *(uint16_t *)(msg->var_len));
	tl->tag = VS_AUDIT_FOP_EXE_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(msg->var_len));

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "syscall"));
	if (NULL == field)
		goto out;
	u32 = (uint32_t *)(msg->syscall_id);
	*u32 = htonl(atol(field));

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "key"));
	if (NULL == field)
		goto out;

	msg->fop = fop;

	//wait vs_audit_path() send event to vsoc
	if (ht_set(cht, (void *)(msg->msg_id), sizeof(msg->msg_id),
				(void *)msg, sizeof(struct vs_audit_file_op)))
		goto out;

	return;
out:
	free(msg);
	return;
}

void vs_audit_syscall(auparse_state_t *au)
{
	char fop = 0;
	char *cur_field = NULL;

	if (NULL == au)
		return;

	auparse_first_record(au);	
	cur_field = (char *)(auparse_find_field(au, "key"));
	if (NULL == cur_field)
		return;

	if (VS_OK == vs_audit_is_file_op((const char *)cur_field, &fop))
		vs_audit_file(au, fop);

	return;
}

void vs_audit_path(auparse_state_t *au)
{
	char *field = NULL;
	char *field_name = NULL;
	size_t field_len = 0;
	char *cp_point = NULL;
	uint32_t u32 = 0;
	//msg_id diff
	struct vs_audit_file_op *item = NULL;
	struct vs_audit_file_op *new_item = NULL;
	struct vs_audit_file_op *first_item = NULL;
	struct vs_audit_file_op *pseudo_item = NULL;
	const au_event_t *evt = NULL;
	hashtable_t *cht = vs_audit_ht();
	uint8_t *send_data = NULL;
	char buff[sizeof(struct vs_audit_file_op) + VS_AUDIT_FOP_VAR_LEN_MAX] = {0};
	uint8_t *u8 = NULL;
	uint16_t *u16 = NULL;
	uint16_t value_len = 0;
	size_t digest_dlen = 0;
	void *dup_data = NULL;
	uint64_t s_time = 0;
	uint64_t e_time = 0;
	uint64_t *pu64 = NULL;
	uint64_t u64 = 0;
	uint32_t *pu32 = NULL;
	char *mode = NULL;
	size_t data_max_len = 0;
	size_t data_real_len = 0;
	struct vs_msg_tl *tl = NULL;

	if (NULL == au || NULL == cht)
		return;

	auparse_first_record(au);	
	field_name = (char *)(auparse_find_field(au, "name"));
	if (NULL == field_name)
		return; 

	if ((1 == strlen(field_name)) && (*field_name == '.'))
		return;

	if ((2 == strlen(field_name)) && strstr(field_name, ".."))
		return;

	auparse_first_record(au);	
	mode = (char *)(auparse_find_field(au, "mode"));
	if (NULL == mode)
		return;
 
	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "objtype"));
	if (NULL == field)
		return; 

	if (strstr(field, "PARENT"))
		return;
	
	evt = auparse_get_timestamp(au);
	if (NULL == evt)
		return;

	u32 = (uint32_t)(htonl(evt->serial));
	item = (struct vs_audit_file_op *)ht_get(cht, &u32, 4, NULL);
	if (NULL == item)
		return;
	
	tl = (struct vs_msg_tl *)((uint8_t *)item + sizeof(struct vs_audit_file_op) + *(uint16_t *)(item->var_len));
	tl->tag = VS_AUDIT_FOP_FILE_T;
	vs_audit_build_tlv(tl, field_name, (uint16_t *)(item->var_len));
	
	if (strstr(field, "CREATE"))
		item->fop = CRT_OP;
	else if (strstr(field, "DELETE"))
		item->fop = DEL_OP;

	pu32 = (uint32_t *)item->mode;
	*pu32 = htonl(atol(mode));	

	//Remove Duplicates. 60s
	digest_dlen = (sizeof(struct vs_audit_file_op) + *(uint16_t *)(item->var_len) - (item->uid - (uint8_t *)item));
	if (digest_dlen < 0)
		return;
	vs_audit_sha256(item->uid, digest_dlen, item->digest);

	dup_data = ht_get(cht, item->digest, sizeof(item->digest), NULL);
	if (NULL == dup_data) {
		data_max_len = sizeof(struct vs_audit_file_op) + VS_AUDIT_FOP_VAR_LEN_MAX;
		
		new_item = malloc(data_max_len);
		if (NULL == new_item)
			return;
		memset(new_item, 0, (data_max_len));

		pu32 = (uint32_t *)(item->retimes);
		*pu32 = *pu32 + 1;		
		memcpy(item->etimestamp, item->timestamp, 8);

		data_real_len = sizeof(struct vs_audit_file_op) + *(uint16_t *)(item->var_len);
		if (data_real_len > data_max_len) {
			free(new_item);
			return;
		}

		memcpy(new_item, item, data_real_len);

		//key:sha256
		ht_set(cht, new_item->digest, sizeof(new_item->digest), (void *)(new_item), data_real_len);

	} else {
		//16 is timestamp+etimestamp size 
		pu32 = (uint32_t *)(((struct vs_audit_file_op *)dup_data)->retimes);
		*pu32 = *pu32 + 1;		
	
		s_time = *((uint64_t *)(((struct vs_audit_file_op *)dup_data)->timestamp));
		e_time = *((uint64_t *)(item->timestamp));


		//60s
		if ((e_time > s_time) && (e_time - s_time < 60000)) {
			u32 = (uint32_t)(htonl(evt->serial));
			//Contain release item, init hashtable set free
			ht_delete(cht, &u32, 4, NULL, NULL);
			return;
		}
		
		first_item = (struct vs_audit_file_op *)(((uint8_t *)dup_data)-sizeof(first_item->digest)-sizeof(first_item->var_len));
	}	

	//delete old item, key by eventid
	ht_delete(cht, &u32, 4, NULL, NULL);

	send_data = buff + sizeof(item->digest) - sizeof(struct vs_msg_tl);
	tl = (struct vs_msg_tl *)send_data;
	tl->tag = HIDPS_FILE_EVENT_TAG;
	value_len = sizeof(struct vs_audit_file_op) - sizeof(item->digest) + *(uint16_t *)(item->var_len);
	*(uint16_t *)(tl->len) = htons(value_len);
	
	if (NULL == dup_data) {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		memcpy((send_data + sizeof(struct vs_msg_tl)), item->var_len, value_len);
		first_item = item;
	} else {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		if (first_item) {
			pu64 = (uint64_t *)(first_item->timestamp + 8);
			*pu64 = *((uint64_t *)(item->timestamp)); 
			memcpy((send_data + sizeof(struct vs_msg_tl)), first_item->var_len, value_len);
		}
	}

	//trans byteorder
	pseudo_item = (struct vs_audit_file_op *)buff;
	
	//var_len
	u16 = (uint16_t *)(pseudo_item->var_len);
	*u16 = htons(*u16);	

	//timestamp
	pu64 = (uint64_t *)(pseudo_item->timestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);
	
	//etimestamp
	pu64 = (uint64_t *)(pseudo_item->etimestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);

	//retimes
	u32 = htonl(*pu32);
	pu32 = (uint32_t *)(pseudo_item->retimes);
	*pu32 = u32;

	pu64 = ((uint64_t *)(item->timestamp));
	u64 = *pu64;	
	//Contain release item, init hashtable set free
	if (dup_data) {
		u32 = (uint32_t)(htonl(evt->serial));
		ht_delete(cht, &u32, 4, NULL, NULL);
	}
	
	send_process(HIDPS_EVENT_CMD, send_data, (value_len + sizeof(struct vs_msg_tl)), 0);

	//recount
	if (first_item) {
		memcpy(first_item->timestamp, &u64, 8);
		memset(first_item->retimes, 0, 4);
	}

	return;
}

void vs_audit_cwd(auparse_state_t *au)
{
	char *field = NULL;
	size_t field_len = 0;
	char *cp_point = NULL;
	uint32_t u32 = 0;
	const au_event_t *evt = NULL;
	struct vs_audit_file_op *item = NULL;
	struct vs_msg_tl *tl = NULL;
	hashtable_t *cht = vs_audit_ht();

	if (NULL == au || NULL == cht)
		return;

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "cwd"));
	if (NULL == field)
		return;

	evt = auparse_get_timestamp(au);
	if (NULL == evt)
		return;

	u32 = (uint32_t)(htonl(evt->serial));
		
	item = (struct vs_audit_file_op *)ht_get(cht, &u32, 4, NULL);
	if (NULL == item)
		return;

	tl = (struct vs_msg_tl *)((uint8_t *)item + sizeof(struct vs_audit_file_op) + *(uint16_t *)(item->var_len));
	tl->tag = VS_AUDIT_FOP_CWD_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(item->var_len));

	return;
}

void vs_audit_user(auparse_state_t *au, int ev_type)
{
	uint8_t *pu8 = NULL;
	void *dup_data = NULL;
	uint16_t value_len = 0;
	char *field = NULL;
	struct vs_audit_user *ulogio = NULL;
	struct vs_audit_user *first_item = NULL;
	struct vs_audit_user *pseudo_item = NULL;
	size_t len = 0;
	struct vs_msg_tl *tl = NULL;
	hashtable_t *cht = vs_audit_ht();
	size_t digest_dlen = 0;
	const au_event_t *evt = NULL;
	uint16_t *pu16 = NULL;
	uint32_t *pu32 = NULL;
	uint64_t *pu64 = NULL;
	uint32_t u32 = 0;
	uint64_t u64 = 0;
	uint64_t s_time = 0;
	uint64_t e_time = 0;
	uint8_t *send_data = NULL;
	char buff[sizeof(struct vs_audit_user) + VS_AUDIT_USER_LOGIO_VAR_LEN_MAX] = {0};

	if (NULL == au)
		return;

	ulogio = malloc(sizeof(struct vs_audit_user) + VS_AUDIT_USER_LOGIO_VAR_LEN_MAX);
	if (NULL == ulogio)
		return;

	memset(ulogio, 0, (sizeof(struct vs_audit_user) + VS_AUDIT_USER_LOGIO_VAR_LEN_MAX));	

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "res"));
	if (NULL == field) {
		free(ulogio);
		return;
	}

	len = strlen(field);	
	if ((len == strlen("success"))
		&& (0 == strncmp(field, "success", len)))
		ulogio->res = 0;
	else if ((len == strlen("failed"))
		&& (0 == strncmp(field, "failed", len)))
		ulogio->res = 1;
	else {
		free(ulogio);
		return;
	}

	if (AUDIT_USER_LOGIN == ev_type)
		ulogio->ev_type = 0;
	else if (AUDIT_USER_LOGOUT == ev_type)
		ulogio->ev_type = 1;
	else if (AUDIT_ADD_USER == ev_type)
		ulogio->ev_type = 2;
	else if (AUDIT_DEL_USER == ev_type)
		ulogio->ev_type = 3;
	else if (AUDIT_ADD_GROUP == ev_type)
		ulogio->ev_type = 4;
	else if (AUDIT_DEL_GROUP == ev_type)
		ulogio->ev_type = 5;
	else if (AUDIT_USER_CHAUTHTOK == ev_type)
		ulogio->ev_type = 6;
	else if (AUDIT_USER_MGMT == ev_type)
		ulogio->ev_type = 7;
	else if (AUDIT_ROLE_ASSIGN == ev_type)
		ulogio->ev_type = 8;
	else {
		free(ulogio);
		return;
	}	

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "acct"));
	if (NULL == field) {
		auparse_first_record(au);	
		field = (char *)(auparse_find_field(au, "id"));
		if (NULL == field) {
			free(ulogio);
			return;
		}
		//trans uid to username
		field = (char *)auparse_interpret_field(au);
	}

	tl = (struct vs_msg_tl *)((uint8_t *)ulogio
			+ sizeof(struct vs_audit_user)
			+ *(uint16_t *)(ulogio->var_len));
	tl->tag = VS_AUDIT_USER_ACCT_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(ulogio->var_len));
	digest_dlen += sizeof(struct vs_msg_tl) + strlen(field);


	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "op"));
	if (NULL == field) {
		free(ulogio);
		return;
	}

	tl = (struct vs_msg_tl *)((uint8_t *)ulogio
			+ sizeof(struct vs_audit_user)
			+ *(uint16_t *)(ulogio->var_len));
	tl->tag = VS_AUDIT_USER_OP_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(ulogio->var_len));
	digest_dlen += sizeof(struct vs_msg_tl) + strlen(field);



	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "exe"));
	if (NULL == field) {
		free(ulogio);
		return;
	}

	tl = (struct vs_msg_tl *)((uint8_t *)ulogio
			+ sizeof(struct vs_audit_user)
			+ *(uint16_t *)(ulogio->var_len));
	tl->tag = VS_AUDIT_USER_EXE_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(ulogio->var_len));
	digest_dlen += sizeof(struct vs_msg_tl) + strlen(field);



	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "addr"));
	if (NULL == field) {
		free(ulogio);
		return;
	}

	tl = (struct vs_msg_tl *)((uint8_t *)ulogio
			+ sizeof(struct vs_audit_user)
			+ *(uint16_t *)(ulogio->var_len));
	tl->tag = VS_AUDIT_USER_PEER_ADDR_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(ulogio->var_len));
	digest_dlen += sizeof(struct vs_msg_tl) + strlen(field);



	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "terminal"));
	if (NULL == field) {
		free(ulogio);
		return;
	}

	tl = (struct vs_msg_tl *)((uint8_t *)ulogio
			+ sizeof(struct vs_audit_user)
			+ *(uint16_t *)(ulogio->var_len));
	tl->tag = VS_AUDIT_USER_TERMINAL_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(ulogio->var_len));



	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "id"));
	if (field) {
		tl = (struct vs_msg_tl *)((uint8_t *)ulogio
				+ sizeof(struct vs_audit_user)
				+ *(uint16_t *)(ulogio->var_len));
		tl->tag = VS_AUDIT_USER_UID_T;
		vs_audit_build_tlv(tl, field, (uint16_t *)(ulogio->var_len));
	}

	evt = auparse_get_timestamp(au);
	if (NULL == evt) {
		free(ulogio);
		return;
	}
	
	*(uint64_t *)(ulogio->timestamp) = evt->sec * 1000 + evt->milli;

	//digest data: ev_type/acct/op/exe/addr
	//1 is ev_type
	digest_dlen += 1; 
	vs_audit_sha256((uint8_t *)(&(ulogio->ev_type)), digest_dlen, ulogio->digest);

	dup_data = ht_get(cht, ulogio->digest, sizeof(ulogio->digest), NULL);
	if (NULL == dup_data) {
		*(uint32_t *)(ulogio->retimes) += 1;
		pu32 = (uint32_t *)(ulogio->retimes);
		
		if (0 == ulogio->res)
			*(uint32_t *)(ulogio->sucess_times) += 1;
		
		*(uint64_t *)(ulogio->etimestamp) = evt->sec * 1000 + evt->milli;
				
		ht_set(cht, ulogio->digest, sizeof(ulogio->digest),
				(void *)ulogio, (sizeof(struct vs_audit_user) + *(uint16_t *)(ulogio->var_len)));
		first_item = ulogio;
	
	} else {
		first_item = (struct vs_audit_user *)dup_data;
		
		*(uint32_t *)(first_item->retimes) += 1;
		if (0 == ulogio->res)
			*(uint32_t *)(first_item->sucess_times) += 1;

		s_time = *((uint64_t *)(first_item->timestamp));
		e_time = *((uint64_t *)(ulogio->timestamp));


		//60s
		if ((e_time > s_time) && (e_time - s_time < 60000)) {
			free(ulogio);
			return;
		}
	}

	send_data = buff + sizeof(ulogio->digest) - sizeof(struct vs_msg_tl);
	tl = (struct vs_msg_tl *)send_data;
	tl->tag = HIDPS_USER_EVENT_TAG;
	value_len = sizeof(struct vs_audit_user) - sizeof(ulogio->digest) + *(uint16_t *)(ulogio->var_len);
	*(uint16_t *)(tl->len) = htons(value_len);

	if (NULL == dup_data) {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		memcpy((send_data + sizeof(struct vs_msg_tl)), ulogio->var_len, value_len);
	} else {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		if (first_item) {
			pu64 = (uint64_t *)(first_item->timestamp + 8);
			*pu64 = *((uint64_t *)(ulogio->timestamp)); 
			memcpy((send_data + sizeof(struct vs_msg_tl)), first_item->var_len, value_len);
		}
	}

	//trans byteorder, only for send data
	//var_len
	pseudo_item = (struct vs_audit_user *)buff;
	pu16 = (uint16_t *)(pseudo_item->var_len);
	*pu16 = htons(*pu16);	

	//timestamp
	pu64 = (uint64_t *)(pseudo_item->timestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);
	
	//etimestamp
	pu64 = (uint64_t *)(pseudo_item->etimestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);

	//retimes
	pu32 = (uint32_t *)(pseudo_item->retimes);
	u32 = *pu32;
	*pu32 = htonl(u32);

	//sucess_times
	pu32 = (uint32_t *)(pseudo_item->sucess_times);
	u32 = *pu32;
	*pu32 = htonl(u32);
	
	pseudo_item->res = ulogio->res;
	pseudo_item->ev_type = ulogio->ev_type;

	//recount update first_item timestamp
	pu64 = ((uint64_t *)(ulogio->timestamp));
	u64 = *pu64;	
	if (first_item != ulogio) {
		memcpy(first_item->timestamp, &u64, 8);
		free(ulogio);
	}

	memset(first_item->retimes, 0, 4);
	memset(first_item->sucess_times, 0, 4);

	send_process(HIDPS_EVENT_CMD, send_data, (value_len + sizeof(struct vs_msg_tl)), 0);
}

void vs_audit_sys_boot(auparse_state_t *au, int ev_type)
{
	uint16_t *pu16 = NULL;
	uint64_t *pu64 = NULL;
	uint64_t u64 = 0;
	uint64_t s_time = 0;
	uint64_t e_time = 0;
	uint32_t *pu32 = NULL;
	uint32_t u32 = 0;
	char *field = NULL;
	void *dup_data = NULL;
	size_t value_len = 0;
	size_t digest_dlen = 0;
	hashtable_t *cht = vs_audit_ht();
	const au_event_t *evt = NULL;
	struct vs_msg_tl *tl = NULL;
	char out[VS_VAR_LEN_MAX+1] = {0};
	struct vs_audit_sys_boot *sboot = NULL;
	struct vs_audit_sys_boot *first_item = NULL;
	struct vs_audit_sys_boot *pseudo_item = NULL;
	uint8_t *send_data = NULL;
	char buff[sizeof(struct vs_audit_avc) + VS_AUDIT_AVC_VAR_LEN_MAX] = {0};

	if (NULL == au || NULL == cht)
		return;

	sboot = malloc(sizeof(struct vs_audit_sys_boot) + VS_AUDIT_SBOOT_VAR_LEN_MAX);
	if (NULL == sboot)
		return;
	memset(sboot, 0, (sizeof(struct vs_audit_sys_boot) + VS_AUDIT_SBOOT_VAR_LEN_MAX));	

	if (AUDIT_SYSTEM_BOOT == ev_type)
		sboot -> ev_type = 0;
	else
		sboot -> ev_type = 1;

	//pname
	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "pid"));
	if (NULL == field) {
		free(sboot);
		return;
	}
	
	if (VS_OK == vs_audit_pname_from_proc_pid(field, out, VS_VAR_LEN_MAX)) {
		tl = (struct vs_msg_tl *)((uint8_t *)sboot
				+ sizeof(struct vs_audit_sys_boot)
				+ *(uint16_t *)(sboot->var_len));
		tl->tag = VS_AUDIT_SBOOT_PNAME_T;
		vs_audit_build_tlv(tl, out, (uint16_t *)(sboot->var_len));
		digest_dlen = *(uint16_t *)(sboot->var_len);
	}

	//uname
	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "uid"));
	if (NULL == field) {
		free(sboot);
		return;
	}
		
	field = (char *)auparse_interpret_field(au);
	tl = (struct vs_msg_tl *)((uint8_t *)sboot
			+ sizeof(struct vs_audit_sys_boot)
			+ *(uint16_t *)(sboot->var_len));
	tl->tag = VS_AUDIT_SBOOT_UNAME_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(sboot->var_len));
	digest_dlen = *(uint16_t *)(sboot->var_len);

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "comm"));
	if (NULL == field) {
		free(sboot);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)sboot
			+ sizeof(struct vs_audit_sys_boot)
			+ *(uint16_t *)(sboot->var_len));
	tl->tag = VS_AUDIT_SBOOT_COMM_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(sboot->var_len));
	digest_dlen = *(uint16_t *)(sboot->var_len);

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "exe"));
	if (NULL == field) {
		free(sboot);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)sboot
			+ sizeof(struct vs_audit_sys_boot)
			+ *(uint16_t *)(sboot->var_len));
	tl->tag = VS_AUDIT_SBOOT_EXE_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(sboot->var_len));
	digest_dlen = *(uint16_t *)(sboot->var_len);

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "addr"));
	if (NULL == field) {
		free(sboot);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)sboot
			+ sizeof(struct vs_audit_sys_boot)
			+ *(uint16_t *)(sboot->var_len));
	tl->tag = VS_AUDIT_SBOOT_ADDR_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(sboot->var_len));
	digest_dlen = *(uint16_t *)(sboot->var_len);


	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "terminal"));
	if (NULL == field) {
		free(sboot);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)sboot
			+ sizeof(struct vs_audit_sys_boot)
			+ *(uint16_t *)(sboot->var_len));
	tl->tag = VS_AUDIT_SBOOT_TERM_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(sboot->var_len));
		

	evt = auparse_get_timestamp(au);
	if (NULL == evt) {
		free(sboot);
		return;
	}
	
	*(uint64_t *)(sboot->timestamp) = evt->sec * 1000 + evt->milli;

	//1 is ev_type	
	digest_dlen += 1;
	vs_audit_sha256((uint8_t *)(uint8_t *)(&(sboot->ev_type)), digest_dlen, sboot->digest);
	dup_data = ht_get(cht, sboot->digest, sizeof(sboot->digest), NULL);
	//Remove Duplicates
	if (NULL == dup_data) {
		*(uint32_t *)(sboot->retimes) += 1;
		*(uint64_t *)(sboot->etimestamp) = evt->sec * 1000 + evt->milli;
				
		ht_set(cht, sboot->digest, sizeof(sboot->digest), sboot, 
					sizeof(struct vs_audit_sys_boot) + *(uint16_t *)(sboot->var_len));
		first_item = sboot;
	
	} else {
		first_item = (struct vs_audit_sys_boot *)dup_data;
		
		*(uint32_t *)(first_item->retimes) += 1;
		s_time = *((uint64_t *)(first_item->timestamp));
		e_time = *((uint64_t *)(sboot->timestamp));


		//60s
		if ((e_time > s_time) && (e_time - s_time < 60000)) {
			free(sboot);
			return;
		}
	}

	//set send data
	send_data = buff + sizeof(sboot->digest) - sizeof(struct vs_msg_tl);
	tl = (struct vs_msg_tl *)send_data;
	tl->tag = HIDPS_SYSBOOT_EVENT_TAG;
	value_len = sizeof(struct vs_audit_sys_boot) - sizeof(sboot->digest) + *(uint16_t *)(sboot->var_len);
	*(uint16_t *)(tl->len) = htons(value_len);

	if (NULL == dup_data) {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		memcpy((send_data + sizeof(struct vs_msg_tl)), sboot->var_len, value_len);
	} else {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		if (first_item) {
			pu64 = (uint64_t *)(first_item->timestamp + 8);
			*pu64 = *((uint64_t *)(sboot->timestamp)); 
			memcpy((send_data + sizeof(struct vs_msg_tl)), first_item->var_len, value_len);
		}
	}

	//trans byteorder
	pseudo_item = (struct vs_audit_sys_boot *)buff;
	
	//var_len
	pu16 = (uint16_t *)(pseudo_item->var_len);
	*pu16 = htons(*pu16);	

	//timestamp
	pu64 = (uint64_t *)(pseudo_item->timestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);
	
	//etimestamp
	pu64 = (uint64_t *)(pseudo_item->etimestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);

	//retimes
	pu32 = (uint32_t *)(pseudo_item->retimes);
	u32 = *pu32;
	*pu32 = htonl(u32);
	
	//recount update first_item timestamp
	pu64 = ((uint64_t *)(sboot->timestamp));
	u64 = *pu64;	
	if (first_item != sboot) {
		memcpy(first_item->timestamp, &u64, 8);
		free(sboot);
	}

	memset(first_item->retimes, 0, 4);

	send_process(HIDPS_EVENT_CMD, send_data, (value_len + sizeof(struct vs_msg_tl)), 0);
}

void vs_audit_soft_updata(auparse_state_t *au)
{
	if (NULL == au)
		return;
}

void vs_audit_mac_decision(auparse_state_t *au)
{
	char *get_p = NULL;
	char *field = NULL;
	void *dup_data = NULL;
	int i = 0;
	FILE *fp = NULL;
	const au_event_t *evt = NULL;
	struct vs_msg_tl *tl = NULL;
	struct vs_audit_avc *avc = NULL;
	struct vs_audit_avc *first_item = NULL;
	struct vs_audit_avc *pseudo_item = NULL;
	char proc_pid[64] = {0};
	char ppbin_line[256] = {0};
	char ppbin_flag = 0;
	char *ppbin_id = 0;
	size_t str_len = 0;
	size_t digest_dlen = 0;
	uint16_t value_len = 0;
	uint16_t *pu16 = NULL;
	uint64_t *pu64 = NULL;
	uint64_t u64 = 0;
	uint64_t s_time = 0;
	uint64_t e_time = 0;
	uint32_t *pu32 = NULL;
	uint32_t u32 = 0;
	hashtable_t *cht = vs_audit_ht();
	uint8_t *send_data = NULL;
	char buff[sizeof(struct vs_audit_avc) + VS_AUDIT_AVC_VAR_LEN_MAX] = {0};

	if (NULL == au || NULL == cht)
		return;

	avc = malloc(sizeof(struct vs_audit_avc) + VS_AUDIT_AVC_VAR_LEN_MAX);
	if (NULL == avc)
		return;
	memset(avc, 0, (sizeof(struct vs_audit_avc) + VS_AUDIT_AVC_VAR_LEN_MAX));	

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "comm"));
	if (NULL == field) {
		free(avc);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)avc
			+ sizeof(struct vs_audit_avc)
			+ *(uint16_t *)(avc->var_len));
	tl->tag = VS_AUDIT_AVC_COMM_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(avc->var_len));

	
	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "name"));
	if (NULL == field) {
		free(avc);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)avc
			+ sizeof(struct vs_audit_avc)
			+ *(uint16_t *)(avc->var_len));
	tl->tag = VS_AUDIT_AVC_NAME_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(avc->var_len));


	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "scontext"));
	if (NULL == field) {
		free(avc);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)avc
			+ sizeof(struct vs_audit_avc)
			+ *(uint16_t *)(avc->var_len));
	tl->tag = VS_AUDIT_AVC_SCO_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(avc->var_len));


	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "tcontext"));
	if (NULL == field) {
		free(avc);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)avc
			+ sizeof(struct vs_audit_avc)
			+ *(uint16_t *)(avc->var_len));
	tl->tag = VS_AUDIT_AVC_TCO_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(avc->var_len));


	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "tclass"));
	if (NULL == field) {
		free(avc);
		return;
	}
	tl = (struct vs_msg_tl *)((uint8_t *)avc
			+ sizeof(struct vs_audit_avc)
			+ *(uint16_t *)(avc->var_len));
	tl->tag = VS_AUDIT_AVC_TCLASS_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(avc->var_len));
	//digest data no content parent process bin
	digest_dlen = *(uint16_t *)(avc->var_len);

	//get parent process bin, not must
	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "pid"));
	if (field) {
		snprintf(proc_pid, sizeof(proc_pid), "/proc/%s/status", field);
		fp = fopen(proc_pid, "r");
		if (fp) {
			while (NULL != fgets(ppbin_line, sizeof(ppbin_line), fp)) {
				if (0 == strncasecmp(ppbin_line, "PPid", 4)) {
					ppbin_flag = 1;
					break;
				}
				memset(ppbin_line, 0, sizeof(ppbin_line));
			}

			if (ppbin_flag) {
				str_len = strlen(ppbin_line);
				//4 is len of "PPid"
				ppbin_id = (ppbin_line + 4);
				while (i < str_len) {
					if (*ppbin_id != ' ') {
						memset(proc_pid, 0, sizeof(proc_pid));				
						snprintf(proc_pid, sizeof(proc_pid), "/proc/%s/cmdline", ppbin_id);
						break;
					}
					ppbin_id++;
				}	
			}

			fclose(fp);
		}
	}

	if (ppbin_flag) {
		memset(ppbin_line, 0, sizeof(ppbin_line));
		fp = fopen(proc_pid, "r");
		if (fp) {
			get_p = fgets(ppbin_line, sizeof(ppbin_line), fp);
			fclose(fp);
		}
	}

	tl = (struct vs_msg_tl *)((uint8_t *)avc
			+ sizeof(struct vs_audit_avc)
			+ *(uint16_t *)(avc->var_len));
	tl->tag = VS_AUDIT_AVC_PBIN_T;
	vs_audit_build_tlv(tl, ppbin_line, (uint16_t *)(avc->var_len));

	evt = auparse_get_timestamp(au);
	if (NULL == evt) {
		free(avc);
		return;
	}
	
	*(uint64_t *)(avc->timestamp) = evt->sec * 1000 + evt->milli;

	vs_audit_sha256((uint8_t *)((uint8_t *)(avc)+sizeof(struct vs_audit_avc)), digest_dlen, avc->digest);
	dup_data = ht_get(cht, avc->digest, sizeof(avc->digest), NULL);

	//Remove Duplicates
	if (NULL == dup_data) {
		*(uint32_t *)(avc->retimes) += 1;
		*(uint64_t *)(avc->etimestamp) = evt->sec * 1000 + evt->milli;
				
		ht_set(cht, avc->digest, sizeof(avc->digest), avc,
				(sizeof(struct vs_audit_avc) + *(uint16_t *)(avc->var_len)));
		first_item = avc;
	
	} else {
		first_item = (struct vs_audit_avc *)dup_data;
		
		*(uint32_t *)(first_item->retimes) += 1;
		s_time = *(uint64_t *)(first_item->timestamp);
		e_time = *(uint64_t *)(avc->timestamp);


		//60s
		if ((e_time > s_time) && (e_time - s_time < 60000)) {
			free(avc);
			return;
		}
	}

	//set send data
	send_data = buff + sizeof(avc->digest) - sizeof(struct vs_msg_tl);
	tl = (struct vs_msg_tl *)send_data;
	tl->tag = HIDPS_MAC_DEC_EVENT_TAG;
	value_len = sizeof(struct vs_audit_avc) - sizeof(avc->digest) + *(uint16_t *)(avc->var_len);
	*(uint16_t *)(tl->len) = htons(value_len);

	if (NULL == dup_data) {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		memcpy((send_data + sizeof(struct vs_msg_tl)), avc->var_len, value_len);
	} else {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		if (first_item) {
			pu64 = (uint64_t *)(first_item->timestamp + 8);
			*pu64 = *((uint64_t *)(avc->timestamp)); 
			memcpy((send_data + sizeof(struct vs_msg_tl)), first_item->var_len, value_len);
		}
	}

	//trans byteorder
	pseudo_item = (struct vs_audit_avc *)buff;
	
	//var_len
	pu16 = (uint16_t *)(pseudo_item->var_len);
	*pu16 = htons(*pu16);	

	//timestamp
	pu64 = (uint64_t *)(pseudo_item->timestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);
	
	//etimestamp
	pu64 = (uint64_t *)(pseudo_item->etimestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);

	//retimes
	pu32 = (uint32_t *)(pseudo_item->retimes);
	u32 = *pu32;
	*pu32 = htonl(u32);
	
	//recount update first_item timestamp
	pu64 = ((uint64_t *)(avc->timestamp));
	u64 = *pu64;	
	if (first_item != avc) {
		memcpy(first_item->timestamp, &u64, 8);
		free(avc);
	}

	memset(first_item->retimes, 0, 4);
	send_process(HIDPS_EVENT_CMD, send_data, (value_len + sizeof(struct vs_msg_tl)), 0);
}

void vs_audit_user_tty(auparse_state_t *au)
{
	uint8_t *pu8 = NULL;
	uint16_t *pu16 = NULL;
	uint64_t *pu64 = NULL;
	uint64_t u64 = 0;
	uint32_t u32 = 0;
	uint32_t *pu32 = NULL;
	uint64_t s_time = 0;
	uint64_t e_time = 0;
	size_t value_len = 0;
	char *field = NULL;
	void *dup_data = NULL;
	size_t digest_dlen = 0;
	struct vs_msg_tl *tl = NULL;
	struct vs_audit_tty *tty = NULL;
	struct vs_audit_tty *first_item = NULL;
	struct vs_audit_tty *pseudo_item = NULL;
	const au_event_t *evt = NULL;
	hashtable_t *cht = vs_audit_ht();
	uint8_t *send_data = NULL;
	char buff[sizeof(struct vs_audit_tty) + VS_AUDIT_TTY_VAR_LEN_MAX] = {0};

	if (NULL == au || NULL == cht)
		return;

	tty = malloc(sizeof(struct vs_audit_tty) + VS_AUDIT_TTY_VAR_LEN_MAX);
	if (NULL == tty)
		return;
	memset(tty, 0, (sizeof(struct vs_audit_tty) + VS_AUDIT_TTY_VAR_LEN_MAX));	

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "op"));
	if (NULL == field) {
		free(tty);
		return;
	}

	tl = (struct vs_msg_tl *)((uint8_t *)tty
			+ sizeof(struct vs_audit_tty)
			+ *(uint16_t *)(tty->var_len));
	tl->tag = VS_AUDIT_TTY_OP_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(tty->var_len));



	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "exe"));
	if (NULL == field) {
		free(tty);
		return;
	}

	tl = (struct vs_msg_tl *)((uint8_t *)tty
			+ sizeof(struct vs_audit_tty)
			+ *(uint16_t *)(tty->var_len));
	tl->tag = VS_AUDIT_TTY_EXE_T;
	vs_audit_build_tlv(tl, field, (uint16_t *)(tty->var_len));
	//diget op/exe
	digest_dlen = *(uint16_t *)(tty->var_len);


	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "user"));
	if (field) {
		tl = (struct vs_msg_tl *)((uint8_t *)tty
				+ sizeof(struct vs_audit_tty)
				+ *(uint16_t *)(tty->var_len));
		tl->tag = VS_AUDIT_TTY_USER_T;
		vs_audit_build_tlv(tl, field, (uint16_t *)(tty->var_len));
	}

	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "terminal"));
	if (field) {
		tl = (struct vs_msg_tl *)((uint8_t *)tty
				+ sizeof(struct vs_audit_tty)
				+ *(uint16_t *)(tty->var_len));
		tl->tag = VS_AUDIT_TTY_TERMINAL_T;
		vs_audit_build_tlv(tl, field, (uint16_t *)(tty->var_len));
	}


	auparse_first_record(au);	
	field = (char *)(auparse_find_field(au, "res"));
	if (NULL == field) {
		free(tty);
		return;
	}
	
	if (strstr(field, "success"))
		tty->res = 0;
	else
		tty->res = 1;	

	evt = auparse_get_timestamp(au);
	if (NULL == evt) {
		free(tty);
		return;
	}
	
	*(uint64_t *)(tty->timestamp) = evt->sec * 1000 + evt->milli;

	//diget op/exe
	vs_audit_sha256(((uint8_t *)tty+sizeof(struct vs_audit_tty)), digest_dlen, tty->digest);
	dup_data = ht_get(cht, tty->digest, sizeof(tty->digest), NULL);
	if (NULL == dup_data) {
		*(uint32_t *)(tty->retimes) += 1;
		if (0 == tty->res)
			*(uint32_t *)(tty->sucess_times) += 1;
		
		*(uint64_t *)(tty->etimestamp) = evt->sec * 1000 + evt->milli;
				
		ht_set(cht, tty->digest, sizeof(tty->digest), tty, (sizeof(struct vs_audit_tty) + *(uint16_t *)(tty->var_len)));
		
		first_item = tty;

	} else {
		first_item = (struct vs_audit_tty *)(dup_data);
		
		*(uint32_t *)(first_item->retimes) += 1;
		if (0 == tty->res)
			*(uint32_t *)(first_item->sucess_times) += 1;	
		s_time = *((uint64_t *)(first_item->timestamp));
		e_time = *((uint64_t *)(tty->timestamp));

		//60s
		if ((e_time > s_time) && (e_time - s_time < 60000)) {
			free(tty);
			return;
		}
	}

	//set send data
	send_data = buff + sizeof(tty->digest) - sizeof(struct vs_msg_tl);
	tl = (struct vs_msg_tl *)send_data;
	tl->tag = HIDPS_USER_TTY_EVENT_TAG;
	value_len = sizeof(struct vs_audit_tty) - sizeof(tty->digest) + *(uint16_t *)(tty->var_len);
	*(uint16_t *)(tl->len) = htons(value_len);
	
	if (NULL == dup_data) {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		memcpy((send_data + sizeof(struct vs_msg_tl)), tty->var_len, value_len);
	} else {
		//It's not a complete copy of item, item->digest mem > vs_msg_tl
		if (first_item) {
			pu64 = (uint64_t *)(first_item->timestamp + 8);
			*pu64 = *((uint64_t *)(tty->timestamp)); 
			memcpy((send_data + sizeof(struct vs_msg_tl)), first_item->var_len, value_len);
		}
	}

	//trans byteorder
	pseudo_item = (struct vs_audit_tty *)buff;

	//var_len
	pu16 = (uint16_t *)(pseudo_item->var_len);
	*pu16 = htons(*pu16);
	
	//timestamp
	pu64 = (uint64_t *)(pseudo_item->timestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);
	
	//etimestamp
	pu64 = (uint64_t *)(pseudo_item->etimestamp);
	u64 = *pu64;
	*pu64 = (((uint64_t) htonl(u64)) << 32) + htonl(u64 >> 32);

	//retimes
	pu32 = (uint32_t *)(pseudo_item->retimes);
	u32 = *pu32;
	*pu32 = htonl(u32);
	
	//sucess_times
	pu32 = (uint32_t *)(pseudo_item->sucess_times);
	u32 = *pu32;
	*pu32 = htonl(u32);

	//res
	pseudo_item->res = tty->res;
	
	//recount update first_item timestamp
	pu64 = ((uint64_t *)(tty->timestamp));
	u64 = *pu64;	
	if (first_item != tty) {
		memcpy(first_item->timestamp, &u64, 8);
		free(tty);
	}
	
	memset(first_item->retimes, 0, 4);
	memset(first_item->sucess_times, 0, 4);
	send_process(HIDPS_EVENT_CMD, send_data, (value_len + sizeof(struct vs_msg_tl)), 0);
}

void vs_audit_bpf(auparse_state_t *au)
{
	if (NULL == au)
		return;

}

void vs_audit_sockaddr(auparse_state_t *au)
{
	if (NULL == au)
		return;

}
