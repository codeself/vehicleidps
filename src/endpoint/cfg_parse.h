#ifndef _CFG_PARSE_H_
#define _CFG_PARSE_H_

#include "comm.h"
#include "vsbase.h"
#include "dev_unique_id.h"

#define SOCK_TYPE_ECLIENT			0
#define SOCK_TYPE_ECLIENT_ISERVER	1
#define SOCK_TYPE_ICLIENT			2

#define INTERNAL_CLIENT_MAX_DEFAULT	8
#define INTERNAL_CLIENT_MAX			16

#define LISTEN_ADDR_KEY				"listen_ip"
#define LISTEN_PORT_KEY				"listen_port"
#define REMOTE_ADDR_KEY				"remote_addr"
#define REMOTE_PORT_KEY				"remote_port"
#define HB_MAX_TIMES_KEY			"heartbeat_max_times"
#define HB_INTERVA_KEY				"heartbeat_interval"
#define MEM_MAX_KEY					"mem_max"
#define CPU_MAX_KEY					"cpu_max"
#define RUN_LOG_LEVEL_KEY			"run_log_level"
#define RUN_LOG_MAX_KEY				"run_log_max"
#define RUN_LOG_PATH_KEY			"run_log_path"
#define RUN_LOG_FILE_KEY            "run_log_file"
#define OFFLINE_EVENT_MAX_KEY 		"offline_event_max"
#define OFFLINE_EVENT_PATH_KEY		"offline_event_path"
#define OFFLINE_EVENT_EXPIRE_KEY	"offline_event_expire"
#define LISTEN_USE_TLS_KEY			"listen_use_ssl"
#define COMPRESS_KEY				"compress"
#define BLK_RBPS_KEY                "blk_rbps"
#define BLK_WBPS_KEY                "blk_wbps"
#define DISK_PART_KEY               "disk_part"
#define DOMAIN_KEY					"domain"
#define CONTROL_UNIT_KEY			"control_unit"
#define SOCK_TYPE_KEY				"sock_type"
#define NIDPS_RULE_PATH_KEY			"nidps_rule_path"
#define HIDPS_RULE_PATH_KEY			"hidps_rule_path"
#define ICLIENT_NUM_MAX_KEY			"internal_client_max"
#define DEV_UNIQUE_ID_KEY			"dev_unique_id"

struct vs_ep_cfg {
	uint8_t remote_addr[VS_SERVER_MAX_LEN];
	long remote_port;
	uint8_t listen_addr[VS_SERVER_MAX_LEN];
	long listen_port;
	int listen_use_tls;
	uint8_t internal_client_max;
	/* 
	 * 0: External client(default)
	 * 1: External client and internal service
	 * 2: internal client
	 */
	uint8_t sock_type;
	long heartbeat_max_times;
	long heartbeat_interval;
    
    //cgroup
	long mem_max;
	long cpu_max;
    long blk_rbps;
    long blk_wbps;
	uint8_t disk_part[VS_PATH_MAX_LEN]; //df -h Filesystem

    uint8_t run_log_level;
	long run_log_max;
	uint8_t run_log_path[VS_PATH_MAX_LEN];
	uint8_t run_log_file[VS_PATH_MAX_LEN];
	
	long offline_event_max;
	long offline_event_expire;
	uint8_t offline_event_path[VS_PATH_MAX_LEN];

	uint8_t event_compress;

	uint8_t nidps_rule_path[VS_PATH_MAX_LEN];
	uint8_t hidps_rule_path[VS_PATH_MAX_LEN];

	uint8_t dev_uid[DEV_UNIQUE_ID_LEN];

	//powertrain、body/comfort、chassis
	uint8_t domain[VS_CPT_MAX_LEN];
	//tbox、hu、gw
	uint8_t control_unit[VS_CPT_MAX_LEN];
};

int vs_cfg_parse(void);
struct vs_ep_cfg* vs_ep_cfg_get(void);

#endif
