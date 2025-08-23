#ifndef _VS_AUDIT_PARSE_H_
#define _VS_AUDIT_PARSE_H_

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "auparse.h"
#include "libaudit.h"
#include "auditd-event.h"

//read, write, execute, attribute
#define RF_RULE_KEY		"readfd"
#define WF_RULE_KEY		"writefd"
#define EXE_RULE_KEY	"exefd"
#define ATT_RULE_KEY	"attfd"

#define RF_OP			1
#define WF_OP			2
#define EXE_OP			3
#define ATT_OP			4
#define DEL_OP			5
#define CRT_OP			6

enum scontext {
	USER_SC,
	ROLE_SC,
	TYPE_SC,
	LEVEL_SC,
	MCS_SC,
	MAX_SC
};

struct vs_audit_common {
	uint8_t digest[32];
	uint8_t var_len[2];
	uint8_t timestamp[8];
};

/*
 * 1、parent process bin	max 128
 * 2、exe with path			max 128
 * 3、cwd. run exe dir		max 128
 * 4、file with path		max 128
 *
 * 3 is T and L
 *	(128+3)*4  
 **/
#define VS_AUDIT_FOP_VAR_LEN_MAX	524

#define VS_VAR_LEN_MAX				128

#define VS_AUDIT_FOP_PBIN_T			1
#define VS_AUDIT_FOP_EXE_T			2
#define VS_AUDIT_FOP_CWD_T			3
#define VS_AUDIT_FOP_FILE_T			4

struct vs_audit_file_op {
	//digest/var_len cant change location
	uint8_t digest[32];
	uint8_t var_len[2];
	/*
	 * timestamp: start time
     * etimestamp: end time
     * retimes: number of repeat
	*/
	uint8_t timestamp[8];
	uint8_t etimestamp[8];
	uint8_t retimes[4];

	uint8_t msg_id[4];
	uint8_t sess_id[4];
	/* The following are de-duplicated fields */
	uint8_t uid[4];
	uint8_t gid[4];
	/* 7777777 = 0x76ADF1 */
	uint8_t mode[4];
	uint8_t fop;
	uint8_t syscall_id[4];	
};



// (128+3)*6
#define VS_AUDIT_USER_LOGIO_VAR_LEN_MAX			786
#define VS_AUDIT_USER_ACCT_T					1
#define VS_AUDIT_USER_EXE_T						2
#define VS_AUDIT_USER_PEER_ADDR_T				3
#define VS_AUDIT_USER_TERMINAL_T				4
#define VS_AUDIT_USER_OP_T						5
#define VS_AUDIT_USER_UID_T						6
struct vs_audit_user {
	uint8_t digest[32];
	uint8_t var_len[2];
	/*
	 * timestamp: start time
     * etimestamp: end time
     * retimes: number of repeat
	*/
	uint8_t timestamp[8];
	uint8_t etimestamp[8];
	uint8_t retimes[4];
	uint8_t sucess_times[4];

	uint8_t res;
	uint8_t ev_type;
	//* ----var field----
	//acct-username
	//exe
	//addr client
	//terminal
	//op
	//uid
};


// (128+3)*6
#define VS_AUDIT_AVC_VAR_LEN_MAX			786
#define VS_AUDIT_AVC_COMM_T					1
#define VS_AUDIT_AVC_NAME_T					2
#define VS_AUDIT_AVC_SCO_T					3
#define VS_AUDIT_AVC_TCO_T					4
#define VS_AUDIT_AVC_TCLASS_T				5
#define VS_AUDIT_AVC_PBIN_T					6
struct vs_audit_avc {
	uint8_t digest[32];
	uint8_t var_len[2];
	/*
	 * timestamp: start time
     * etimestamp: end time
     * retimes: number of repeat
	*/
	uint8_t timestamp[8];
	uint8_t etimestamp[8];
	uint8_t retimes[4];
	
	/*
	 * ----var field----
	 * comm			//op source
	 * name			//op target. dir/file etc.
	 * scontext
	 * tcontext
	 * tclass		//target class
	 * pbin			//parent process bin
	 *  	
	*/
};




// (128+3)*6
#define VS_AUDIT_SBOOT_VAR_LEN_MAX			786
#define VS_AUDIT_SBOOT_PNAME_T				1
#define VS_AUDIT_SBOOT_UNAME_T				2
#define VS_AUDIT_SBOOT_COMM_T				3
#define VS_AUDIT_SBOOT_EXE_T				4
#define VS_AUDIT_SBOOT_TERM_T				5
#define VS_AUDIT_SBOOT_ADDR_T				6

struct vs_audit_sys_boot {
	uint8_t digest[32];
	uint8_t var_len[2];
	/*
	 * timestamp: start time
     * etimestamp: end time
     * retimes: number of repeat
	*/
	uint8_t timestamp[8];
	uint8_t etimestamp[8];
	uint8_t retimes[4];
	uint8_t ev_type;
	
	/*
	 * ----var field----
	 * pname			//boot process name
	 * uname			//boot user name
	 * comm				//command
	 * exe				//bin with path
	 * addr				//peer addr
	 * terminal			//terminal
	*/
};





// (128+3)*4
#define VS_AUDIT_TTY_VAR_LEN_MAX			524
#define VS_AUDIT_TTY_OP_T					1
#define VS_AUDIT_TTY_EXE_T					2
#define VS_AUDIT_TTY_USER_T					3
#define VS_AUDIT_TTY_TERMINAL_T				4
struct vs_audit_tty {
	uint8_t digest[32];
	uint8_t var_len[2];
	/*
	 * timestamp: start time
     * etimestamp: end time
     * retimes: number of repeat
	*/
	uint8_t timestamp[8];
	uint8_t etimestamp[8];
	uint8_t retimes[4];
	uint8_t sucess_times[4];
	uint8_t res;	
	/*
	 * ----var field----
	 * op				//operation
	 * exe				//exe bin
	 * user				//user
	 * terminal			//terminal 	
	*/
};


void vs_audit_syscall(auparse_state_t *au);
void vs_audit_path(auparse_state_t *au);
void vs_audit_cwd(auparse_state_t *au);
void vs_audit_user(auparse_state_t *au, int event_type);
void vs_audit_sys_boot(auparse_state_t *au, int event_type);
void vs_audit_soft_updata(auparse_state_t *au);
void vs_audit_mac_decision(auparse_state_t *au);
void vs_audit_user_tty(auparse_state_t *au);
void vs_audit_bpf(auparse_state_t *au);
void vs_audit_sockaddr(auparse_state_t *au);

#endif
