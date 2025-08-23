#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#include "cfg_parse.h"
#include "vsbase.h"
#include "cmdtag.h"
#include "vs_libev.h"
#include "data_process.h"

static struct ev_loop *heartbeat_loop = NULL;
static ev_timer heartbeat_timer;

static struct rcv_obj obj;

static int times = 0;
static pthread_mutex_t hb_mutex;

static struct vs_ep_cfg *cfg = NULL;

static void heartbeat_times_calc(int i)
{
    pthread_mutex_lock(&hb_mutex);
	times += i;
	if (times < 0)
		times = 0;	
    pthread_mutex_unlock(&hb_mutex);
}

static void heartbeat_times_zero()
{
    pthread_mutex_lock(&hb_mutex);
	times = 0;	
    pthread_mutex_unlock(&hb_mutex);
}

static char heartbeat_rcv_response(uint8_t *data, int data_len)
{
	heartbeat_times_calc(-1);

	return VS_OK;
}

extern void communication_close_sk();
static void endpoint_client_heartbeat(EV_P_ ev_timer *w, int revents)
{
	if (times > cfg->heartbeat_max_times) {
		heartbeat_times_zero();	
		communication_close_sk();
	}

	send_process(HEARTBEAT_CMD, NULL, 0, 0);

	heartbeat_times_calc(1);
}


static int heartbeat_rcv_init()
{
    obj.cmd = HEARTBEAT_CMD;
    obj.tag = 0;
    obj.call_flag = 0;
    obj.pfunc = heartbeat_rcv_response;
    obj.bfunc = NULL;
    obj.ffunc = NULL; 
    
    if (data_process_reg(&obj))
        return VS_ERR;

    return VS_OK; 
}

int endpoint_client_heartbeat_init()
{
	cfg = vs_ep_cfg_get();
	if (NULL == cfg)
		return VS_ERR;

	if (heartbeat_rcv_init())
		return VS_ERR;

	heartbeat_loop = vs_libev_get_loop();
	if (NULL == heartbeat_loop)
		return VS_ERR;

	pthread_mutex_init(&(hb_mutex), NULL);

	ev_timer_init(&heartbeat_timer, endpoint_client_heartbeat, 3.0, cfg->heartbeat_interval);
	ev_timer_start(heartbeat_loop, &heartbeat_timer);

	return VS_OK;
}
