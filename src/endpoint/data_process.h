#ifndef _DATA_PROCESS_H_
#define _DATA_PROCESS_H_

#include "vsbase.h"
#include "dev_unique_id.h"

#define VS_CMD_LEN		1
#define VS_TAG_LEN		1	
#define VS_VALUE_LEN	2
#define VS_TM_LEN		8

#define RULE_OK             0
#define RULE_FORMAT_ERR     1
#define RULE_PROCESS_FAIL   2
#define RULE_HANDLE_NULL    3
#define RULE_LOAD_FAIL      4

#define SEND_DATA_LEN_OVER			5
#define SEND_DATA_COMPRESS_LEN_OVER	6

#define PFUNC_PARA_ERR      -1

#define BFUNC_CALLED        1
#define PFUNC_CALLED        (1<<1)
#define FFUNC_CALLED        (1<<2)

struct vs_msg_head {
	uint8_t version;
	uint8_t cmd;
	uint8_t timestamp[VS_TM_LEN];
	uint8_t dev_uid[DEV_UNIQUE_ID_LEN];
	uint8_t flag;
    uint8_t dlen[2];
};

struct vs_msg_tl {
	uint8_t tag;
	uint8_t len[VS_VALUE_LEN];
};

struct rcv_result {
	uint8_t tag;
	uint8_t cmd;
	uint8_t len[2];
	char result;
};

typedef char (*process)(uint8_t *data, int data_len);
typedef char (*process_before)(uint8_t cmd, uint8_t tag);
typedef char (*process_finish)(uint8_t cmd, uint8_t tag);
typedef char (*startup)(uint8_t cmd, uint8_t tag);

/*
 *	cmd: msg major categories
 *  data: TLV data
 *  data_len: TLV data len
 *			  If compression is enabled. data len max VS_SK_RCV_MAX_LEN - 128 
 *
 *  segment: 1 is seg.If the data len exceeds 0xffff or (VS_SK_RCV_MAX_LEN - 128). 
 *			 0 is last segment or data len not exceed.
 *			 
 */
char send_process(uint8_t cmd, char *data, uint16_t data_len, uint8_t segment);
char rcv_process_entry(uint8_t *data, int data_len);
char build_report_msg_head(struct vs_msg_head *head, uint8_t cmd, uint8_t subpkg);

struct rcv_obj {
    uint8_t cmd;
    uint8_t tag;
    char call_flag;
	//for soc rule
    process pfunc;
    process_before bfunc;
    process_finish ffunc;

	//for bin startup load local rule 
    startup sfunc; 
};

char data_process_reg(struct rcv_obj *obj);
char data_process_init(void);

#endif
