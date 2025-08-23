#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <dirent.h>
#include <unistd.h>

#include "vs_base.h"
#include "queue.h"
#include "comm.h"
#include "vsbase.h"
#include "vs_libev.h"
#include "cfg_parse.h"
#include "linklist.h"
#include "crypto_engine.h"

#define VS_OFFLINE_EVENT_SAVE_MAX			100
#define VS_OFFLINE_EVENT_READ				1
#define VS_OFFLINE_EVENT_WRITE				2
#define VS_OFFLINE_EVENT_SEND_MAX_LEN		(32*1024)

static linked_list_t *oe_file_name = NULL;
static queue_t *offline_event_q = NULL;
static struct ev_loop *offline_event_loop = NULL;
static ev_timer offline_event_timer;
static struct vs_ep_cfg *cfg = NULL;
static FILE *offline_event_fp = NULL;
static unsigned long long expire_sec = 0;

extern char communication_sock_stat();
extern int communication_client_send_direct(const unsigned char *data, size_t data_len);

char vs_offline_event_save_data(char *data, size_t data_len)
{
	if (queue_push_right(offline_event_q, (void *)data))
		return VS_ERR;
}

static int vs_offline_event_filename_sort(void *v1, void *v2)
{
	if (NULL == v1 || NULL == v2)
		return 1;

	if (strcmp((const char *)v1, (const char *)v2) <= 0)
		return 1;

	return -1;
}

static char vs_offline_event_file_open(char type, char *file, size_t path_len)
{
	DIR *dir = NULL;
	struct dirent *entry;
	char offline_file[1024] = {0};
	char st_file[1024] = {0};
	int min = 0;
	int max = 0;
	size_t fname_len = 0;
	char *start = NULL;
	char *fname_first = NULL;
	char *fname_last = NULL;
	struct timeval tv;
	struct tm *tm_info;
	struct tm file_tm;
	time_t file_name_sec = 0;
	char ymd[32] = {0};
	char date[32] = {0};
	char *end = 0;
	struct stat st;
	unsigned long long offline_event_total_size = 0;

	if (offline_event_fp) {
		fsync(fileno(offline_event_fp));
		fclose(offline_event_fp);
		offline_event_fp = NULL;
	}

	snprintf(offline_file, sizeof(offline_file), "%s",
				cfg->offline_event_path);

	if (access(cfg->offline_event_path, F_OK) < 0)
		if (vs_create_dir((const char *)(cfg->offline_event_path)))
			return VS_ERR;
	
	dir = opendir(offline_file);
	if (NULL == dir)
		return VS_ERR;

	if (gettimeofday(&tv, NULL))
		return VS_ERR;
	tm_info = localtime(&tv.tv_sec);
	strftime(ymd, sizeof(ymd), "%Y-%m-%d", tm_info);

	while ((entry = readdir(dir)) != NULL) {
		fname_len = strlen(entry->d_name);

		if (1 == fname_len && '.' == entry->d_name[0]
			|| (2 == fname_len && '.' == entry->d_name[0] && '.' == entry->d_name[1]))
			continue;

		end = strrchr(entry->d_name, '-');
		if (NULL == end)
			continue;

		memcpy(date, entry->d_name, (end - entry->d_name));
		memset(&file_tm, 0, sizeof(struct tm));
		if (NULL == strptime((const char *)date, "%Y-%m-%d", &file_tm))
			continue;
		file_name_sec = mktime(&file_tm);

		memset(st_file, 0, sizeof(st_file));
		snprintf(st_file, sizeof(st_file), "%s/%s", cfg->offline_event_path, entry->d_name);	

		if (tv.tv_sec > (file_name_sec + expire_sec)) {
			//del expire file
			remove((const char *)(st_file));
			continue;
		}

		if (list_push_value(oe_file_name, (void *)(strdup((const char *)(entry->d_name))))) {
			closedir(dir);
			return VS_ERR;
		}

		if (stat(st_file, &st) < 0)
			continue;

		offline_event_total_size += st.st_size;	
	}
	
	closedir(dir);
	
	list_sort(oe_file_name, vs_offline_event_filename_sort);
	fname_first = (char *)list_fetch_value(oe_file_name, 0);;
	fname_last = (char *)list_fetch_value(oe_file_name, (list_count(oe_file_name) - 1));;

	memset(offline_file, 0, sizeof(offline_file));
	if (VS_OFFLINE_EVENT_WRITE == type) {
		if (fname_first && (offline_event_total_size > cfg->offline_event_max)) {
			memset(offline_file, 0, sizeof(offline_file));
			snprintf(offline_file, sizeof(offline_file), "%s/%s", cfg->offline_event_path, fname_first);
			//total over, del oldest file
			remove(offline_file);
		}

		if (NULL == fname_last) {
			snprintf(offline_file, sizeof(offline_file), "%s/%s-%s", cfg->offline_event_path, ymd, "1");
			offline_event_fp = fopen(offline_file, "a");
			if (NULL == offline_event_fp)
				return VS_ERR;

			return VS_OK;
		} else {
			if (strncmp(ymd, fname_last, sizeof(ymd))) {
				//new
				snprintf(offline_file, sizeof(offline_file), "%s/%s-%s", cfg->offline_event_path, ymd, "1");
				offline_event_fp = fopen(offline_file, "a");
				if (NULL == offline_event_fp)
					return VS_ERR;
				return VS_OK;
			} else {
				
				snprintf(offline_file, sizeof(offline_file), "%s/%s", cfg->offline_event_path, fname_last);
				offline_event_fp = fopen(offline_file, "a");
				if (NULL == offline_event_fp)
					return VS_ERR;
	
				if (fstat(fileno(offline_event_fp), &st)) {
					fclose(offline_event_fp);
					offline_event_fp = NULL;
					return VS_ERR;
				}

				//1MB
				if (st.st_size < (1024*1024))
					return VS_OK;

				//over 1MB, create new file
				fclose(offline_event_fp);
				offline_event_fp = NULL;

				start = strrchr(entry->d_name, '-');	
				if (NULL == start) {
					offline_event_fp = NULL;
					return VS_ERR;
				}

				start += 1;
				memset(offline_file, 0, sizeof(offline_file));
				//new
				snprintf(offline_file, sizeof(offline_file), "%s/%s-%d", cfg->offline_event_path, ymd, (atoi(start) + 1));
				offline_event_fp = fopen(offline_file, "a");
				if (NULL == offline_event_fp)
					return VS_ERR;
				return VS_OK;
			}
		}	
	}
	
	if (VS_OFFLINE_EVENT_READ == type) {
		if (NULL == fname_first)
			return VS_OK;

		snprintf(offline_file, sizeof(offline_file), "%s/%s", cfg->offline_event_path, fname_first);

		offline_event_fp = fopen(offline_file, "r");
		snprintf(file, path_len, "%s", offline_file);
		if (NULL == offline_event_fp)
			return VS_ERR;

		return VS_OK;
	}
	
	return VS_OK;
}

static void vs_offline_event_write()
{
	int i = 0;
	char *data = NULL;
	unsigned short data_len = 0;
	unsigned short total_len = 0;
	char *cipher_text = NULL;
	char *base64 = NULL;
	unsigned int base64_len = 0;
	unsigned int base64_buff_len = 0;
	unsigned char file_path[1024] = {0};
	int loop_times = 0;
	unsigned short msg_len = 0;
	struct crypto_para cytp;                                                                                                            
	struct crypto_engine cyte;

	if (VS_OK == communication_sock_stat())
		return;

	vs_offline_event_file_open(VS_OFFLINE_EVENT_WRITE, file_path, sizeof(file_path));
	if (NULL == offline_event_fp)
		return;

	loop_times = queue_count(offline_event_q);
	if (loop_times >= VS_OFFLINE_EVENT_SAVE_MAX)
		loop_times = VS_OFFLINE_EVENT_SAVE_MAX;

	memset(&cytp, 0, sizeof(struct crypto_para));
	cytp.type = CRYPTO_WHITEBOX;
	cytp.op = OP_ENCRYPT;
	cytp.alg = ALG_AES;
	cytp.mode = ALG_MODE_CTR;

	cyte.para = &cytp;
	if (crypto_engine_init(&cyte)) {
		memset(&cytp, 0, sizeof(struct crypto_para));
		return;
	}

	for (i = 0; i < loop_times; i++) {

		data = (char *)queue_pop_left(offline_event_q);
		if (NULL == data)
			continue;
		data_len = *((unsigned short *)data);
		total_len = data_len + sizeof(unsigned short);
		cipher_text = malloc(total_len);
		if (NULL == cipher_text) {
			//re-enqueue
			queue_push_left(offline_event_q, (void *)data);
			continue;	
		}

		cyte.update(&cyte, data, total_len, cipher_text, total_len);	

		base64_buff_len = 2*total_len;
		base64 = malloc(base64_buff_len);
		if (NULL == base64) {
			free(cipher_text);
			queue_push_left(offline_event_q, (void *)data);
			continue;
		}
    	
		base64_len = vs_base64_encode(cipher_text, total_len, base64, base64_buff_len);
		base64[base64_len] = '\n';

    	if (base64_len != fwrite((const void *)base64, 1, base64_len, offline_event_fp)) {
			queue_push_left(offline_event_q, (void *)data);
		} else {
			fwrite("\n", 1, 1, offline_event_fp);
			msg_len = *((unsigned short *)data);
			memset(data, 0, (msg_len + sizeof(unsigned short)));
			free(data);
		}
			
		free(cipher_text);
		free(base64);
	}
	
	memset(&cytp, 0, sizeof(struct crypto_para));
}

static void vs_offline_event_send()
{
	int cipher_len = 0;
	char *data = NULL;
	unsigned short data_len = 0;
	char line[2048] = {0};
	char *cleartext = NULL;
	char cipher[2048] = {0};
	struct crypto_para cytp;                                                                                                            
	struct crypto_engine cyte;
	unsigned char file_path[1024] = {0};

	if (VS_OK != communication_sock_stat())
		return;

	vs_offline_event_file_open(VS_OFFLINE_EVENT_READ, file_path, sizeof(file_path));
	if (NULL == offline_event_fp)
		return;

	memset(&cytp, 0, sizeof(struct crypto_para));
	cytp.type = CRYPTO_WHITEBOX;
	cytp.op = OP_DECRYPT;
	cytp.alg = ALG_AES;
	cytp.mode = ALG_MODE_CTR;

	cyte.para = &cytp;
	if (crypto_engine_init(&cyte)) {
		memset(&cytp, 0, sizeof(struct crypto_para));
		return;
	}

	while (fgets(line, sizeof(line), offline_event_fp) != NULL) {
		line[2047] = 0;
		//-1, skip '\n'
        cipher_len = vs_base64_decode(line, strlen(line)-1, cipher, sizeof(cipher));
        if (cipher_len <= 0) {
			memset(line, 0, sizeof(line));
			continue;
		}
   
		cleartext = malloc(cipher_len);
		memset(cleartext, 0, cipher_len); 
		cyte.update(&cyte, cipher, cipher_len, cleartext, cipher_len);	
		
		data_len = *((unsigned short *)cleartext);
		data = cleartext + sizeof(unsigned short);
		
		if (communication_client_send_direct((const unsigned char *)data, data_len) <= 0) {
			vs_offline_event_save_data(cleartext, (data_len+sizeof(unsigned short)));
		} else {
			free(cleartext);
		}
		
		memset(line, 0, sizeof(line));
	}

	remove(file_path);
	
	memset(&cytp, 0, sizeof(struct crypto_para));
	memset(line, 0, sizeof(line));
	memset(cipher, 0, sizeof(cipher));
	memset(file_path, 0, sizeof(file_path));
}

static void vs_offline_event_timer(EV_P_ ev_timer *w, int revents)
{
	vs_offline_event_write();
	vs_offline_event_send();
}

int offline_event_init()
{
	cfg = vs_ep_cfg_get();
	if (NULL == cfg)
		return VS_ERR;

	if (cfg->offline_event_expire < 30)
		cfg->offline_event_expire = 30;
	expire_sec = cfg->offline_event_expire * 86400; 

	offline_event_loop = vs_libev_get_loop();
	if (NULL == offline_event_loop)
		return VS_ERR;
	
	offline_event_q = queue_create();
	if (NULL == offline_event_q)
		return VS_ERR;

	oe_file_name = list_create();
	if (NULL == oe_file_name)
		return VS_ERR;

	ev_timer_init(&offline_event_timer, vs_offline_event_timer, 5.0, 10.0);
	ev_timer_start(offline_event_loop, &offline_event_timer);

	return VS_OK;
}
