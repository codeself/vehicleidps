#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <arpa/inet.h>

#include "cfg_parse.h"
#include "comm.h"
#include "cmdtag.h"
#include "queue.h"
#include "data_process.h"
#include "vs_queue_mng.h"
#include "vs_log.h"
#include "dev_unique_id.h"

static uint8_t send_data_compress = 0; 
static struct rcv_obj robj[VS_CMD_MAX][VS_TAG_MAX] = {0};
static struct dev_unique_id *dev_uid = NULL;

static char vs_msg_is_response(uint8_t cmd)
{
	if (HEARTBEAT_CMD == cmd)
		return VS_OK;

	return VS_ERR;
}

char build_report_msg_head(struct vs_msg_head *head, uint8_t cmd, uint8_t subpkg)
{
	uint64_t utime = 0;
	uint64_t *putime;
	struct timeval time;

	if (NULL == head)
		return VS_ERR;
	
	head->version = 1;
	head->cmd = cmd;
	head->flag = subpkg;
	
	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;
	utime = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
	putime = (uint64_t *)(head->timestamp);
	*putime = utime;

	if (NULL == dev_uid)
		dev_uid = vs_get_dev_uid(); 
	
	memcpy((void *)(head->dev_uid), (const void *)(dev_uid->id), DEV_UNIQUE_ID_LEN);

	return VS_OK;
}

static uint8_t get_send_pri_by_cmd(uint8_t cmd)
{
	if (HEARTBEAT_CMD == cmd)
		return VS_QUEUE_PRI_H;
	else
		return VS_QUEUE_PRI_M;
}

static char send_process_fin(uint8_t cmd, char *data, uint16_t data_len, uint8_t pri, uint8_t subpkg)
{
	queue_t *q = NULL;
	char *value = NULL;
	size_t value_len = 0;	
	struct vs_msg_head head;
	unsigned short *msg_len = NULL;
	uint16_t *dl = NULL;

	//128 reserved for compress head
	if (send_data_compress && (data_len > (VS_SK_RCV_MAX_LEN - 128)))
		return SEND_DATA_COMPRESS_LEN_OVER;

	if (pri >= VS_QUEUE_PRI_END)
		return VS_ERR;

	q = vs_queue_get(pri);
	if (NULL == q)
		return VS_ERR;

	if (AGENT_EVENT_CMD != cmd) {
		memset(&head, 0, sizeof(head));
		build_report_msg_head(&head, cmd, subpkg);
	
		if (data) {	
			value_len = sizeof(struct vs_msg_head) + data_len;
			dl = (uint16_t *)(head.dlen);
			*dl = htons(data_len);
		} else {
			value_len = sizeof(struct vs_msg_head);
		}	
	} else { 
		value_len = data_len;
		
		if (NULL == data)
			return VS_ERR;
	}

	//to do 
	//1.write local log file
	//2. use mem pool
	value = malloc(value_len + sizeof(short));
	if (NULL == value)
		return VS_ERR;	

	//msg format: |msg len|msg|
	msg_len = (unsigned short *)value;
	*msg_len = value_len;

	if (AGENT_EVENT_CMD != cmd) {	
		memcpy((void *)(value + sizeof(short)), (const void *)(&head), sizeof(struct vs_msg_head));
		if (data)
			memcpy((void *)(value + sizeof(short) + sizeof(struct vs_msg_head)), (const void *)data, data_len);
	} else {	
		memcpy((void *)(value + sizeof(short)), (const void *)data, data_len);
	}

	//to do write local log file
	if (queue_push_right(q, (void*)value))
		return VS_ERR;

	return VS_OK;
}

char send_process(uint8_t cmd, char *data, uint16_t data_len, uint8_t segment)
{
	uint8_t pri = VS_QUEUE_PRI_L;
 
	//struct vs_msg_head head.dlen max 0xffff
	if (data_len > 0xffff)
		return SEND_DATA_LEN_OVER;

	pri = get_send_pri_by_cmd(cmd);

	//to do: Control the transmission frequency	

	return send_process_fin(cmd, data, data_len, pri, segment);
}

char rcv_process(uint8_t *data, int data_len, char *fail_cmd, char *fail_tag)
{
    char i = 0, j = 0;
	uint8_t *tlv = NULL;
	struct vs_msg_head *head = NULL;
    int remain_len = 0;
    uint8_t tag = 0;
    uint16_t len = 0;
    char ret = -1;
    struct rcv_obj *this_robj = NULL;
	uint16_t dl = 0;
	uint16_t tdl = 0;

    if (NULL == data 
        || NULL == fail_cmd
        || NULL == fail_tag)
        return PFUNC_PARA_ERR;
    
	if (data_len < (sizeof(struct vs_msg_head))
		|| data_len > VS_SK_RCV_MAX_LEN)
		return RULE_FORMAT_ERR;

	head = (struct vs_msg_head *)data;
	if (HEARTBEAT_CMD == head->cmd) {
		robj[head->cmd][0].pfunc(NULL, 0);
		return VS_OK;	
	}
	
	tlv = data + sizeof(struct vs_msg_head);

	if (head->cmd >= VS_CMD_MAX
		|| *tlv >= VS_TAG_MAX)
		return RULE_FORMAT_ERR;

	dl = ntohs(*(uint16_t *)(head->dlen)); 
    for (remain_len = dl; remain_len >= sizeof(struct vs_msg_tl); ) {
        tag = *tlv;
		tdl = ntohs(*(uint16_t *)(tlv + 1));
        this_robj = &(robj[head->cmd][tag]); 
	    if (NULL == this_robj->pfunc)
		    return RULE_HANDLE_NULL;

        if (0 == (BFUNC_CALLED & this_robj->call_flag)) {
            this_robj->bfunc(head->cmd, tag);
            this_robj->call_flag |= BFUNC_CALLED;
        }

		len = tdl + sizeof(struct vs_msg_tl);

		//maybe error len in tlv's L
		if (remain_len < len)
			break;
	
	    ret = this_robj->pfunc(tlv, len);
        if (RULE_OK != ret) {
            *fail_cmd = head->cmd;
            *fail_tag = tag;        
            return ret;
        }

        this_robj->call_flag |= PFUNC_CALLED;

		//to next tlv
		if (remain_len >= len) {
			remain_len -= len;
			tlv += len;
		}
    }

    //sub pkg
    if (head->flag)
        return RULE_OK;

    //load rule
    for (i = 0; i < VS_CMD_MAX; i++) {
        for (j = 0; j < VS_TAG_MAX; j++)
            if (robj[i][j].ffunc
                && (robj[i][j].call_flag & PFUNC_CALLED)) {
                ret = this_robj->ffunc(robj[i][j].cmd, robj[i][j].tag);
                if (ret)
                    ret = RULE_LOAD_FAIL;

                robj[i][j].call_flag = 0;

                *fail_cmd = robj[i][j].cmd;
                *fail_tag = robj[i][j].tag;
            } 
    }
    
    return ret;
}

char rcv_process_entry(uint8_t *data, int data_len)
{
	short *len = NULL;
    char fail_cmd = 0;
    char fail_tag = 0;
	char ret_dp = 0;
	struct rcv_result result;
	struct vs_msg_head *msg_head = NULL;
	struct vs_msg_tl *body_prefix = NULL;

	if (NULL == data || data_len <= 0)
		return VS_ERR;

	msg_head = (struct vs_msg_head *)(data);
	body_prefix = (struct vs_msg_tl *)(data + sizeof(struct vs_msg_head));	
	
	ret_dp = rcv_process(data, data_len, &fail_cmd, &fail_tag);

	if (VS_OK == vs_msg_is_response(msg_head->cmd))
		return VS_OK;

	memset(&result, 0, sizeof(result));
    if (ret_dp)
	    result.tag = fail_tag;
    else
	    result.tag = body_prefix->tag;
	len = (short *)(result.len);
	*len = 1;
	*len = htons(*len);
	result.result = ret_dp;
	if (0 == msg_head->flag)
		send_process(msg_head->cmd, (char *)(&result), sizeof(result), 0);	
} 

char data_process_reg(struct rcv_obj *obj)
{
    if (NULL == obj
        || obj->cmd >= VS_CMD_MAX
        || obj->tag >= VS_TAG_MAX)
        return VS_ERR;

    robj[obj->cmd][obj->tag].cmd = obj->cmd; 
    robj[obj->cmd][obj->tag].tag = obj->tag; 
    robj[obj->cmd][obj->tag].call_flag = 0; 
    robj[obj->cmd][obj->tag].pfunc = obj->pfunc;
    robj[obj->cmd][obj->tag].bfunc = obj->bfunc;
    robj[obj->cmd][obj->tag].ffunc = obj->ffunc;
    robj[obj->cmd][obj->tag].sfunc = obj->sfunc;

    return VS_OK; 
}

char data_process_init(void)
{
	char ret = 0;
	int i = 0, j = 0;
	struct vs_ep_cfg *ep_cfg = NULL;

	ep_cfg = vs_ep_cfg_get();
	if (NULL == ep_cfg)
		return VS_ERR;

	dev_uid = vs_get_dev_uid(); 

	send_data_compress = ep_cfg->event_compress; 

	for (i = 0; i < VS_CMD_MAX; i++) {
		for (j = 0; j < VS_TAG_MAX; j++) {
			if (robj[i][j].sfunc) {
				ret = robj[i][j].sfunc(i, j);
			}
			
			if (ret) {

				vs_log(VS_LOG_ALERT, "[%s, %d] startup load rule fail(maybe haven't rule), CMD = %d, TAG = %d\n",
						__func__, __LINE__, i, j);
				return ret;
			}
		}
	}

	return VS_OK;
} 
