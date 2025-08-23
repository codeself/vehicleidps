#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

#include "suricata-common.h"
#include "debug.h"
#include "detect.h"
#include "flow.h"
#include "conf.h"
#include "decode.h"
#include "data_process.h"
#include "cmdtag.h"

#define NIDPS_ALERT_MAX_32			32
#define NIDPS_ALERT_MAX_16			16
#define NIDPS_ALERT_SEND_INTERVAL	180

struct NidpsAlertSCId {
	/*
	 * sid, set by the 'sid' rule keyword
	 * SOC finds the 'msg' from the rules based on 'sid'
	 */
	uint8_t sid[4];
	/*
	 * class_id: Correlation by 'classtype' rule keyword.
	 *		nidps_classification_conf: line1 class_id = 0, line2 class_id = 1 ........
     * 
	 *		util-classification-config.c
     * SCClassConfParseFile()-->SCClassConfAddClasstype() 
	 */
	uint8_t class_id[2];
};

//struct nidps_alert_hdr {
struct NidpsAlert {
	uint8_t first_time[8];
	uint8_t layer3_type[2];
	uint8_t layer4_type;	
	uint8_t src_port[2];
	uint8_t dst_port[2];
	uint8_t ip_type;
	//src ip (4bytes if ip_type == 4. 16bytes if ip_type == 6)
	//dst ip (4bytes if ip_type == 4. 16bytes if ip_type == 6)
	//NIDPS_EVENT_SCID_SUBTAG
		//1byte num NidpsAlertSCId
		//NidpsAlertSCId
		//NidpsAlertSCId
		//..............
	//NIDPS_EVENT_DEDUP_SUBTAG
};

struct NidpsIpPort {
	uint8_t port[2];
	uint8_t ip[16];
};

struct NidpsAlertDedupData {
	uint8_t first_time[8];
	uint8_t start_time[8];
	uint8_t end_time[8];
	uint16_t times;
	uint16_t src_ip_port_num;
	struct NidpsIpPort src_ip_port_list[NIDPS_ALERT_MAX_32];	
};

struct NidpsAlertDedupKey {
	uint8_t layer3_type[2];
	uint8_t layer4_type;
	uint8_t scid_num;
	struct NidpsAlertSCId scid[NIDPS_ALERT_MAX_16];
	uint8_t ip_type;
	struct NidpsIpPort dst_ip_port;
};

int NidpsAlert(const Packet *p);
int NidpsWhitelistAlert(const Packet *p);
