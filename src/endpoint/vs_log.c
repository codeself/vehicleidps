#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <sys/time.h>
#include <stdarg.h>

#include "comm.h"
#include "cfg_parse.h"
#include "vs_log.h"
#include "vs_base.h"

static FILE *log_fp = NULL;
static uint32_t log_size = 0;
static pthread_mutex_t log_mtx;

static struct vs_ep_cfg *cfg = NULL;

void vs_log(int level, const char *format, ...)
{
	va_list ap;
	int ret;
    struct timeval tv;
    struct timezone tz;
    struct tm *t;
	size_t log_len = 0;
    char log_timestamp[64] = {0};

    if (NULL == format
        || NULL == cfg
        || cfg->run_log_level < level)
        return;

    pthread_mutex_lock(&log_mtx);
    gettimeofday(&tv, &tz);
    t = localtime(&tv.tv_sec);
    if (NULL == t || log_size > cfg->run_log_max) {
        pthread_mutex_unlock(&log_mtx);
        return;
    }
   
    //write timestamp 
    snprintf(log_timestamp, sizeof(log_timestamp), "[%d-%d-%d %d:%d:%d.%ld] ",
                1900+t->tm_year, 1+t->tm_mon, t->tm_mday,
                t->tm_hour, t->tm_min, t->tm_sec, tv.tv_usec);

	log_len = strlen(log_timestamp);
	log_size += log_len;
    
    fwrite(log_timestamp, 1, log_len, log_fp);

    //write log content
    va_start(ap, format);
    ret = vfprintf(log_fp, format, ap);
    va_end(ap);

    fflush(log_fp);

    if (ret > 0)    	
        log_size += ret;

    pthread_mutex_unlock(&log_mtx);
}

int log_init(void)
{
    char log_file[512] = {0};
    cfg = vs_ep_cfg_get();

    if (NULL == cfg)
        return VS_ERR;
    
    pthread_mutex_init(&log_mtx, NULL);    

	if (cfg->run_log_level < VS_LOG_EMERG || cfg->run_log_level > VS_LOG_DEBUG)
		cfg->run_log_level = VS_LOG_CRIT;

	if (vs_create_dir((const char *)(cfg->run_log_path)))
		return VS_ERR;
 
    snprintf(log_file, sizeof(log_file), "%s/%s", cfg->run_log_path, cfg->run_log_file);

    log_fp = fopen(log_file, "w+");
    if (NULL == log_fp)
        return VS_ERR;    
    
    return VS_OK;
}
