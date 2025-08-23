#ifndef _CMDTAG_H_
#define _CMDTAG_H_

/*
 * ====================== cmd what ==============================
 * #define WHAT_CMD
 * #define WHAT_TAG_1
 * #define WHAT_TAG_2
 * 
 */


/*============================== cmd heartbeat ==============================*/
#define HEARTBEAT_CMD			1


/*============================== cmd HIDPS rule ==============================*/
#define HIDPS_RULE_CMD			2

#define HIDPS_AUDIT_RULE_TAG	1


/*============================== cmd NIDPS rule ==============================*/
#define NIDPS_RULE_CMD			3
#define NIDPS_RULE_TAG			1


/******************************* cmd HIDPS EVENT *******************************/
#define HIDPS_EVENT_CMD					4

#define HIDPS_FILE_EVENT_TAG			1	
#define HIDPS_SYSBOOT_EVENT_TAG			2	
#define HIDPS_SOFT_UPDATE_EVENT_TAG		3	
#define HIDPS_MAC_DEC_EVENT_TAG			4	
#define HIDPS_USER_TTY_EVENT_TAG		5	
#define HIDPS_BPF_EVENT_TAG				6	
#define HIDPS_SOCK_EVENT_TAG			7	
#define HIDPS_USER_EVENT_TAG			8	

#define HIDPS_CPU_PERCENT_TAG			9
#define HIDPS_MEM_PERCENT_TAG			10
#define HIDPS_DISKI_PERCENT_TAG			11
#define HIDPS_DISKO_PERCENT_TAG			12

#define HIDPS_HIDDEN_PROCESS_TAG		13


/******************************* cmd NIDPS EVENT *******************************/
#define NIDPS_EVENT_CMD					5

#define NIDPS_EVENT_TAG					1
#define NIDPS_EVENT_SCID_SUBTAG			1
#define NIDPS_EVENT_DEDUP_SUBTAG		2


/******************************* cmd AGENT EVENT *******************************/
#define AGENT_EVENT_CMD					6

/******************************* cmd AUDIT *******************************/
#define AUDIT_CMD						7

#define AUDIT_SSL_DONE_TAG				1
#define AUDIT_SSL_ERR_TAG				2
//subtag for AUDIT_SSL_DONE_TAG/AUDIT_SSL_ERR_TAG value
#define AUDIT_SSL_SUBJECT_SUBTAG		1
#define AUDIT_SSL_ISSUER_SUBTAG			2
#define AUDIT_SSL_FINGERPRINT_SUBTAG	3
#define AUDIT_SSL_SNI_SUBTAG			4
#define AUDIT_SSL_DEDUP_SUBTAG			5

#define AUDIT_FTP_TAG					3
#define AUDIT_FTP_DEDUP_SUBTAG			1

#define AUDIT_SSH_TAG					4
#define AUDIT_SSH_CLIENT_SOFT_SUBTAG	1
#define AUDIT_SSH_CLIENT_SVER_SUBTAG	2
#define AUDIT_SSH_SERVER_SOFT_SUBTAG	3
#define AUDIT_SSH_SERVER_SVER_SUBTAG	4
#define AUDIT_SSH_DEDUP_SUBTAG			5

#define AUDIT_HTTP_TAG					5
#define AUDIT_HTTP_URL_SUBTAG			1
#define AUDIT_HTTP_DEDUP_SUBTAG			2

#define AUDIT_NUM_BYTES_USED			6

#define AUDIT_DNS_TAG					7
#define AUDIT_DNS_HOST_SUBTAG			1
#define AUDIT_DNS_DEDUP_SUBTAG			2

#define AUDIT_NTP_TAG					8
#define AUDIT_NTP_DOMAIN_SUBTAG			1
#define AUDIT_NTP_DEDUP_SUBTAG			2

#define AUDIT_BLUETOOTH_TAG				9
#endif
