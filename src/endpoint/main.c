#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>

#include <errno.h>  
#include <fcntl.h>

#include "data_process.h"
#include "vs_log.h"
#include "cfg_parse.h"
#include "communication.h"
#include "cgroup_cfg.h"
#include "heartbeat.h"
#include "vs_queue_mng.h"
#include "dev_unique_id.h"
#include "data_deduplication.h"

#include "vs_libev.h"
#include "comm.h"

static struct ev_loop *vs_event_loop;

#if VS_HIDPS_ENABLE == 1
extern char hidps_init();
#endif

#if VS_NIDPS_ENABLE == 1
extern char nidps_init();
#endif

extern int offline_event_init();

static void signal_handler(int signum)
{
	if (signum == SIGTSTP)
		exit(0);
}

void vs_signal_process()
{
	signal(SIGPIPE, SIG_IGN);
	signal(SIGTTOU, SIG_IGN);
	signal(SIGTTIN, SIG_IGN);

	signal(SIGTSTP, signal_handler);
}

static int vs_cmd_parser(int argc, char *argv[])
{
	if (argc < 1 || NULL == argv)
        return VS_ERR;
	
	if ((strlen(argv[1]) == strlen("-v"))
		&& strstr(argv[1], "-v")) {
		printf("\n");
		printf("Soft Version: %s\n", VS_VERSION);
		printf("\n");
		return VS_OK;
	} else if ((strlen(argv[1]) == strlen("-build-arg"))
		&& strstr(argv[1], "-build-arg")) {
		printf("\n");
		printf("Bin Name: %s\n", VS_ED_BIN_NAME);
		printf("Soft Version: %s\n", VS_VERSION);
		printf("Build Time: %s\n", BUILD_TIME_WITH_TZ);
		
		printf("\n");
		printf("HIDPS: %s\n", VS_HIDPS_ENABLE ? "enable" : "disable");
		printf("NIDPS: %s\n", VS_NIDPS_ENABLE ? "enable" : "disable");
		printf("TLS LIB: %s\n", VS_TLS_OPENSSL ? "openssl" : "mbedtls");
		printf("DEV ID: %s\n", VS_DEV_UID_USE_CFG ? "test(from cfg file)" : "real(from api)");
		printf("BLUETOOTH: %s\n", VS_NIDPS_BLUETOOTH_ENABLE ? "enable" : "disable");
		printf("NFC: %s\n", VS_NIDPS_NFC_ENABLE ? "enable" : "disable");
		printf("\n");
		return VS_OK;
	} else {
		printf("\n");
		printf("Usage: \n");
		printf("\t vsendpoint -v\n");
		printf("\t vsendpoint -build-arg\n");
		printf("\n");
		return VS_OK;
	}
	
	return VS_OK;	
}

int main(int argc, char *argv[])
{
	if (argc > 1)
		return vs_cmd_parser(argc, argv);

	vs_signal_process();

	if (vs_cfg_parse()) {
        printf("[%s, %d] cfg parse fail!\n",
						__func__, __LINE__);
		return VS_ERR;
    }
    
	if (log_init()) {
        printf("[%s, %d] log module init fail! [%s]\n",
					__func__, __LINE__, strerror(errno));
        return VS_ERR;
    }

	if (vs_data_dedup_init()) {
		vs_log(VS_LOG_ALERT, "[%s, %d]%s\n",
				__func__, __LINE__, "vs data deduplication init fail!");
		return VS_ERR;
	}

    if (vs_cgroup_set()) {
		vs_log(VS_LOG_ALERT, "[%s, %d]%s\n",
				__func__, __LINE__, "vs cgroup set fail!");
		//return VS_ERR;
    }

	if (vs_queue_init()) {
		vs_log(VS_LOG_ALERT, "[%s, %d]%s\n",
				__func__, __LINE__, "vs queue init fail!");
		return VS_ERR;
	}
    
    vs_libev_init();

    if (communication_init()) {
		vs_log(VS_LOG_ALERT, "[%s, %d]%s\n",
				__func__, __LINE__, "communication module init fail!");
        return VS_ERR;
    }

	if (offline_event_init()) {
		vs_log(VS_LOG_ALERT, "[%s, %d]%s\n",
				__func__, __LINE__, "offline event module init fail!");
        return VS_ERR;
	}

	if (endpoint_client_heartbeat_init()) {
        printf("[%s, %d] heartbeat init fail!\n", __func__, __LINE__);
        return VS_ERR;
	}

#if VS_HIDPS_ENABLE == 1
    if (hidps_init()) {
		vs_log(VS_LOG_ALERT, "[%s, %d]%s\n",
				__func__, __LINE__, "hidps module init fail! maybe auditd is already running!");
        return VS_ERR;
    }
#endif

#if VS_NIDPS_ENABLE == 1
    if (nidps_init()) {
		vs_log(VS_LOG_ALERT, "[%s, %d]%s\n",
				__func__, __LINE__, "hidps module init fail!");
        return VS_ERR;
    }
#endif

	vs_dev_uid_init();
	data_process_init();
    vs_libev_run();

	return VS_OK;	
}
