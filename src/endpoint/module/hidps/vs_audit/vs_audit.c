#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/types.h>

#include "auparse.h"
#include "libaudit.h"
//#include "msg_typetab.h"
#include "auditd-event.h"
#include "aes_whitebox.h"

#include "cfg_parse.h"
#include "comm.h"
#include "cmdtag.h"
#include "vs_log.h"
#include "vs_libev.h"
#include "data_process.h"
#include "vs_audit_ctl.h"
#include "vs_audit_parse.h"
#include "hashtable.h"
#include "crypto_engine.h"
#include "vs_base.h"

#define AUDIT_PARA_MAX  32
static struct rcv_obj audit_rcv_obj;
static char *cur_para[AUDIT_PARA_MAX] = {0};
static FILE *rule_file_fp = NULL;

#define AUDIT_RULE_F        "audit-rule"
#define AUDIT_RULE_BACK_F   ".audit-rule"
static char audit_rule_f[VS_PATH_MAX_LEN + 16];
static char audit_rule_back_f[VS_PATH_MAX_LEN + 16];
static char *audit_rule_path = NULL;

static int audit_nl_fd = -1;
static struct ev_io audit_nl_watcher;
static ev_timer audit_data_timeout_timer;
static ev_timer audit_load_rule_timer;
static struct ev_loop *cur_loop;
static hashtable_t *audit_ht = NULL;
static pthread_mutex_t ht_mutex;

//MAX_AUDIT_MESSAGE_LENGTH + "type=LOGIN msg=" + "\n"
#define AUDIT_LOG_LEN_MAX	(MAX_AUDIT_MESSAGE_LENGTH + 64)
static char *audit_log_str = NULL;

static char audit_rule_ctl(char *rule)
{
    char i = 0;
    char *p = NULL;
    char *spchar = " ";

    if (NULL == rule)
        return VS_ERR;

    p = strtok(rule, spchar);
    while ((p != NULL) && i < AUDIT_PARA_MAX) {
        cur_para[i] = strdup(p);
        
        p = strtok(NULL, spchar);
        i++;
    }

    if (AUDIT_CTL_OK != vs_audit_rule_process(i, cur_para))
        return VS_ERR;

    return VS_OK;
}

char audit_rule_finish()
{
	int ret = 0;
    uint8_t cipher_text[VS_RULE_MAX_SIZE] = {0};
    uint8_t cache[VS_RULE_MAX_SIZE*2] = {0};
    size_t base64_len = 0;
	char clear_rule[64] = {0};
	struct crypto_para cytp;
	struct crypto_engine cyte;

	if (rule_file_fp) {
        fsync(fileno(rule_file_fp));
        fclose(rule_file_fp);
        rule_file_fp = NULL;
    }

    rule_file_fp = fopen((const char *)audit_rule_f, "r");
    if (NULL == rule_file_fp)
        goto audit_rule_err;
   
	snprintf(clear_rule, sizeof(clear_rule), "%s", "auditctl -D"); 
    if (audit_rule_ctl(clear_rule))
        goto audit_rule_err; 

	memset(&cytp, 0, sizeof(struct crypto_para));
	cytp.type = CRYPTO_WHITEBOX;
	cytp.op = OP_DECRYPT;
	cytp.alg = ALG_AES;
	cytp.mode = ALG_MODE_CTR;

	cyte.para = &cytp;
	if (crypto_engine_init(&cyte))
		return VS_ERR;
 
    while (fgets(cache, sizeof(cache), rule_file_fp) != NULL) {
        ret = vs_base64_decode(cache, strlen(cache), cipher_text, sizeof(cipher_text));
        if (ret <= 0)
            goto audit_rule_err;

        memset(cache, 0, sizeof(cache));
        
		if (cyte.update(&cyte, cipher_text, ret, cache, sizeof(cache)))
			goto audit_rule_err;

        if (audit_rule_ctl((char *)cache))
            goto audit_rule_err;
    }

    fclose(rule_file_fp);
    rule_file_fp = NULL;
	memset(&cytp, 0, sizeof(struct crypto_para));
	//for timer reload rule
	ev_timer_stop(cur_loop, &audit_load_rule_timer);

    return VS_OK;

audit_rule_err:
	if (rule_file_fp)
		fclose(rule_file_fp);
    rule_file_fp = NULL;
	memset(&cytp, 0, sizeof(struct crypto_para));
    audit_rule_ctl(clear_rule);
	
	ev_timer_start(cur_loop, &audit_load_rule_timer);

    return VS_ERR;    
}

static void audit_reload_rule(EV_P_ ev_timer *w, int revents)
{
	audit_rule_finish();	
}

char audit_bfunc(uint8_t cmd, uint8_t tag)
{
    if (HIDPS_RULE_CMD != cmd
        || HIDPS_AUDIT_RULE_TAG != tag)
    return VS_ERR;
    
    if (rule_file_fp) {
        fclose(rule_file_fp);
        rule_file_fp = NULL;
    }

    if (vs_create_dir((const char *)audit_rule_path))
        return VS_ERR;

    rule_file_fp = fopen((const char *)audit_rule_back_f, "w+");
    if (NULL == rule_file_fp)
        return VS_ERR;

    return VS_OK; 
}

char audit_ffunc(uint8_t cmd, uint8_t tag)
{
    int ret = 0;
    
    if (HIDPS_RULE_CMD != cmd
        || HIDPS_AUDIT_RULE_TAG != tag)
    return VS_ERR;

    if (rule_file_fp) {
        fsync(fileno(rule_file_fp));
        fclose(rule_file_fp);
        rule_file_fp = NULL;
    }

    ret = rename((const char *)audit_rule_back_f, (const char *)audit_rule_f);
    if (ret)
        return VS_ERR;

	//If this fails, the timer loading rule is enabled	
	audit_rule_finish();

	return VS_OK;
}

char audit_pfunc(uint8_t *data, int data_len)
{
    char i = 0;
    char *p = NULL;
    uint8_t *v = NULL;
    size_t rule_size = 0;
    uint8_t cipher_text[VS_RULE_MAX_SIZE] = {0};
    uint8_t base64[VS_RULE_MAX_SIZE*2] = {0};
    unsigned int base64_len = 0;
	struct crypto_para cytp;
	struct crypto_engine cyte;

    if (NULL == data || data_len <= sizeof(struct vs_msg_tl))
        return VS_ERR;

    v = data + sizeof(struct vs_msg_tl);
    rule_size = data_len - sizeof(struct vs_msg_tl);
    if (rule_size > VS_RULE_MAX_SIZE)
        return VS_ERR; 

	memset(&cytp, 0, sizeof(struct crypto_para));
	cytp.type = CRYPTO_WHITEBOX;
	cytp.op = OP_ENCRYPT;
	cytp.alg = ALG_AES;
	cytp.mode = ALG_MODE_CTR;

	cyte.para = &cytp;
	if (crypto_engine_init(&cyte)) {
		memset(&cytp, 0, sizeof(struct crypto_para));
		return VS_ERR;
	}

	if (cyte.update(&cyte, v, rule_size, cipher_text, VS_RULE_MAX_SIZE)) {
		memset(&cytp, 0, sizeof(struct crypto_para));
		return VS_ERR;
	}

    base64_len = vs_base64_encode(cipher_text, rule_size, base64, sizeof(base64));
	if (base64_len >= sizeof(base64)) {
		memset(&cytp, 0, sizeof(struct crypto_para));
		return VS_ERR;
	}

	base64[base64_len] = '\n'; 
    if (base64_len != fwrite((const void *)base64, 1, base64_len, rule_file_fp)) {
		memset(&cytp, 0, sizeof(struct crypto_para));
        return VS_ERR;
	}
 
	memset(&cytp, 0, sizeof(struct crypto_para));

    return VS_OK;
}

char audit_sfunc(uint8_t cmd, uint8_t tag)
{
	if (HIDPS_RULE_CMD != cmd || HIDPS_AUDIT_RULE_TAG != tag)
		return VS_ERR;

	audit_rule_finish();
}

/*
 * example: auparse/test/auparse_test.c
 *  
 */
static void audit_msg_process(struct auditd_event *ev)
{
#if 0
	int walked_fields = 0;
#endif

    if (NULL == ev || NULL == ev->reply.message)
        return;

	//NOTICE!!!: must end with '\n' 
	snprintf(audit_log_str, AUDIT_LOG_LEN_MAX, "type=%s msg=%s\n",
				audit_msg_type_to_name(ev->reply.type), ev->reply.message);

	audit_log_str[AUDIT_LOG_LEN_MAX-1] = 0;
	//printf("[%s, %d]%s\n", __func__, __LINE__, audit_log_str);

	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, audit_log_str);
	if (NULL == au)
		return;

	if (auparse_first_record(au) <= 0)
		return;

#if 0
	printf("event has %u records\n", auparse_get_num_records(au));

	auparse_first_field(au);
	do {
		walked_fields++;
		printf("[%d]        %s=%s (%s)\n",
			walked_fields,
			auparse_get_field_name(au),
			auparse_get_field_str(au),
			auparse_interpret_field(au));
	} while (auparse_next_field(au) > 0);
	printf("\n");
#endif

    pthread_mutex_lock(&ht_mutex);
	//type: audit-userspace-3.1.1/auparse/normalize.c
	switch (ev->reply.type) {
	case AUDIT_SYSCALL:
		vs_audit_syscall(au);
		break;
	case AUDIT_PATH:
		vs_audit_path(au);
		break;
	case AUDIT_CWD:
		vs_audit_cwd(au);
		break;
	case AUDIT_USER_LOGIN:
	case AUDIT_USER_LOGOUT:
	case AUDIT_ADD_USER:
	case AUDIT_DEL_USER:
	case AUDIT_ADD_GROUP:
	case AUDIT_DEL_GROUP:
	case AUDIT_USER_CHAUTHTOK:
	case AUDIT_USER_MGMT:
	case AUDIT_ROLE_ASSIGN:
		vs_audit_user(au, ev->reply.type);
		break;
	case AUDIT_SYSTEM_BOOT:
	case AUDIT_SYSTEM_SHUTDOWN:
		vs_audit_sys_boot(au, ev->reply.type);
		break;
	case AUDIT_SOFTWARE_UPDATE:
		vs_audit_soft_updata(au);
		break;
	case AUDIT_AVC:
		vs_audit_mac_decision(au);
		break;
	case AUDIT_USER_TTY:
		vs_audit_user_tty(au);
		break;
	case AUDIT_BPF:
		vs_audit_bpf(au);
		break;
	case AUDIT_SOCKADDR:
		vs_audit_sockaddr(au);
		break;
	default:
		break;
	}
    pthread_mutex_unlock(&ht_mutex);

	auparse_destroy(au);

	return;
}

static void audit_nl_ev_handler(struct ev_loop *loop, struct ev_io *io, int revents)
{
    int rc = 0;
    struct auditd_event cur_event;

    memset(&cur_event, 0, sizeof(struct auditd_event)); 
    
    rc = audit_get_reply(audit_nl_fd, &(cur_event.reply), GET_REPLY_NONBLOCKING, 0);
    if (rc <= 0)
        return;
    
	switch (cur_event.reply.type) {
	case NLMSG_NOOP:
	case NLMSG_DONE:
	case NLMSG_ERROR:
	case AUDIT_GET:
	case AUDIT_WATCH_INS...AUDIT_WATCH_LIST:
	case AUDIT_ADD_RULE...AUDIT_GET_FEATURE:
	case AUDIT_FIRST_DAEMON...AUDIT_LAST_DAEMON:
	case AUDIT_REPLACE:
		break;
	case AUDIT_SIGNAL_INFO:
        //rule add fail info
        break;
    default:
        if (cur_event.reply.type != AUDIT_EOE)
            audit_msg_process(&cur_event);
        break;
    }

	if (cur_event.reply.message != cur_event.reply.msg.data)
		free((void *)(cur_event.reply.message));
}

static void vs_audit_ht_free(void *data)
{
	if (data)
		free(data);
}

static ht_iterator_status_t audit_value_callback(hashtable_t *table, void *value, size_t vlen, void *user)
{
	uint64_t utime = 0;
	uint64_t difftime = 0;
	struct timeval time;
	struct vs_audit_common *common_data = NULL;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	common_data = (struct vs_audit_common *)value;
	if (utime > *(uint64_t *)(common_data->timestamp)) {
		difftime = utime - *(uint64_t *)(common_data->timestamp);
		//5mins 
		//if (difftime > 300000) {
		if (difftime > 120000) {
			//printf("[%s, %d] release %p\n", __func__, __LINE__, value);
			return HT_ITERATOR_REMOVE;
		}
	}

	return HT_ITERATOR_CONTINUE;
}

static void audit_data_timeout(EV_P_ ev_timer *w, int revents)
{
    pthread_mutex_lock(&ht_mutex);
	ht_foreach_value(audit_ht, audit_value_callback, NULL);	
    pthread_mutex_unlock(&ht_mutex);
}

static char vs_audit_read_msg_from_kernel_init()
{
    //netlink
    audit_nl_fd = audit_open();
    if (audit_nl_fd < 0)
        return VS_ERR;

    if (audit_set_pid(audit_nl_fd, getpid(), WAIT_YES) < 0)
        return VS_ERR;
    
    ev_io_init(&audit_nl_watcher, audit_nl_ev_handler, audit_nl_fd, EV_READ);
    ev_io_start(cur_loop, &audit_nl_watcher);

	//Start after 60 seconds, 10.0/per
	ev_timer_init(&audit_data_timeout_timer, audit_data_timeout, 60.0, 5.0);
	ev_timer_start(cur_loop, &audit_data_timeout_timer);

    return VS_OK;
}

hashtable_t *vs_audit_ht()
{
	return audit_ht;
}
 
int vs_audit_init()
{
	struct vs_ep_cfg *ep_cfg = NULL;

    audit_rcv_obj.cmd = HIDPS_RULE_CMD;
    audit_rcv_obj.tag = HIDPS_AUDIT_RULE_TAG;
    audit_rcv_obj.call_flag = 0;
    audit_rcv_obj.pfunc = audit_pfunc;
    audit_rcv_obj.bfunc = audit_bfunc;
    audit_rcv_obj.ffunc = audit_ffunc; 
    audit_rcv_obj.sfunc = audit_sfunc; 

	ep_cfg = vs_ep_cfg_get();
	if (NULL == ep_cfg)
		return VS_ERR;

	audit_rule_path = (char *)(ep_cfg->hidps_rule_path);
	snprintf(audit_rule_f, sizeof(audit_rule_f), "%s/%s", (char *)(ep_cfg->hidps_rule_path), AUDIT_RULE_F);
	snprintf(audit_rule_back_f, sizeof(audit_rule_back_f), "%s/%s", (char *)(ep_cfg->hidps_rule_path), AUDIT_RULE_BACK_F);

    cur_loop = vs_libev_get_loop();
	if (NULL == cur_loop)
		return VS_ERR;

	audit_ht = ht_create(512, 0, vs_audit_ht_free);
	if (NULL == audit_ht)
		return VS_ERR;

	pthread_mutex_init(&(ht_mutex), NULL);

	audit_log_str = malloc(AUDIT_LOG_LEN_MAX);
	if (NULL == audit_log_str)
		return VS_ERR;

	memset(audit_log_str, 0, AUDIT_LOG_LEN_MAX);
 
    if (data_process_reg(&audit_rcv_obj))
        return VS_ERR;

    if (vs_audit_read_msg_from_kernel_init())
        return VS_ERR;

	ev_timer_init(&audit_load_rule_timer, audit_reload_rule, 3.0, 5.0);

    return VS_OK; 
}
