#include "suricata-common.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "suricata.h"
#include "conf.h"
#include "debug.h"
#include "detect-parse.h"
#include "detect.h"
#include "detect-engine.h"

#include "soc-rule.h"
#include "comm.h"
#include "cmdtag.h"
#include "vs_log.h"
#include "vs_libev.h"
#include "vs_base.h"
#include "cfg_parse.h"
#include "data_process.h"
#include "crypto_engine.h"

struct ev_loop *cur_loop = NULL; 

static struct rcv_obj nidps_rcv;
static ev_timer nidps_load_rule_timer;
static FILE *rule_file_fp = NULL;

#define NIDPS_RULE_F        "nidps-rule"
#define NIDPS_RULE_BACK_F   ".nidps-rule"
static char nidps_rule_f[VS_PATH_MAX_LEN + 16];
static char nidps_rule_back_f[VS_PATH_MAX_LEN + 16];
static char *nidps_rule_path = NULL;

extern int ProcessSigStringLine(DetectEngineCtx *de_ctx, DetectEngineCtx *whitelist_de_ctx,
								char *fname, char *line, int lineno,
								int *good_sigs, int *bad_sigs,
								int *wl_good_sigs, int *wl_bad_sigs);
char nidps_rule_finish(DetectEngineCtx *de_ctx, DetectEngineCtx *whitelist_de_ctx,
						int *good_sigs, int *bad_sigs, int *wl_good_sigs, int *wl_bad_sigs)
{
	int lineno = 0;
	int ret = 0;
    uint8_t cipher_text[VS_RULE_MAX_SIZE] = {0};
    uint8_t cache[VS_RULE_MAX_SIZE*2] = {0};
	struct crypto_para cytp;
	struct crypto_engine cyte;

	if (NULL == de_ctx
		|| NULL == good_sigs
		|| NULL == bad_sigs
		|| NULL == wl_good_sigs
		|| NULL == wl_bad_sigs)
		return VS_ERR;

	if (rule_file_fp) {
        fsync(fileno(rule_file_fp));
        fclose(rule_file_fp);
        rule_file_fp = NULL;
    }

	//No files need to be loaded
	if (0 != access((const char *)nidps_rule_f, F_OK))
		return VS_OK;

    rule_file_fp = fopen((const char *)nidps_rule_f, "r");
    if (NULL == rule_file_fp)
        goto nidps_rule_err;
   
	memset(&cytp, 0, sizeof(struct crypto_para));
	cytp.type = CRYPTO_WHITEBOX;
	cytp.op = OP_DECRYPT;
	cytp.alg = ALG_AES;
	cytp.mode = ALG_MODE_CTR;

	cyte.para = &cytp;
	if (crypto_engine_init(&cyte)) {
		fclose(rule_file_fp);
		rule_file_fp = NULL;
		return VS_ERR;
	} 

    while (fgets((char *)cache, sizeof(cache), rule_file_fp) != NULL) {
		lineno++;
        ret = vs_base64_decode((const unsigned char *)cache,
								strlen((const char *)cache),
								cipher_text, sizeof(cipher_text));
        if (ret <= 0)
            goto nidps_rule_err;

        memset(cache, 0, sizeof(cache));
        
		if (cyte.update(&cyte, cipher_text, ret, cache, sizeof(cache)))
			goto nidps_rule_err;

		//add nidps rule
		ProcessSigStringLine(de_ctx, whitelist_de_ctx, nidps_rule_f, (char *)cache, lineno,
								good_sigs, bad_sigs, wl_good_sigs, wl_bad_sigs);
    }

    fclose(rule_file_fp);
    rule_file_fp = NULL;
	memset(&cytp, 0, sizeof(struct crypto_para));
	//for timer reload rule
	ev_timer_stop(cur_loop, &nidps_load_rule_timer);

    return VS_OK;

nidps_rule_err:
	if (rule_file_fp)
		fclose(rule_file_fp);
    rule_file_fp = NULL;
	memset(&cytp, 0, sizeof(struct crypto_para));
	
	ev_timer_start(cur_loop, &nidps_load_rule_timer);

    return VS_ERR;    
}

static void nidps_reload_rule(EV_P_ ev_timer *w, int revents)
{
	DetectEngineReloadStart();
}

static char nidps_sfunc(uint8_t cmd, uint8_t tag)
{
	if (NIDPS_RULE_CMD != cmd || NIDPS_RULE_TAG != tag)
		return VS_ERR;

	return VS_OK;
}

static char nidps_ffunc(uint8_t cmd, uint8_t tag)
{
    int ret = 0;
    
    if (NIDPS_RULE_CMD != cmd
        || NIDPS_RULE_TAG != tag)
    return VS_ERR;

    if (rule_file_fp) {
        fsync(fileno(rule_file_fp));
        fclose(rule_file_fp);
        rule_file_fp = NULL;
    }

    ret = rename((const char *)nidps_rule_back_f, (const char *)nidps_rule_f);
    if (ret)
        return VS_ERR;

	//If this fails, the timer set reload flag	
	DetectEngineReloadStart();

	return VS_OK;
}

static char nidps_pfunc(uint8_t *data, int data_len)
{
    uint8_t *v = NULL;
    size_t rule_size = 0;
    uint8_t cipher_text[VS_RULE_MAX_SIZE] = {0};
    uint8_t base64[VS_RULE_MAX_SIZE*2] = {0};
    unsigned int base64_len = 0;
	struct crypto_para cytp;
	struct crypto_engine cyte;

    if (NULL == data || data_len <= (int)(sizeof(struct vs_msg_tl)))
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

static char nidps_bfunc(uint8_t cmd, uint8_t tag)
{
    if (NIDPS_RULE_CMD != cmd
        || NIDPS_RULE_TAG != tag)
    return VS_ERR;
    
    if (rule_file_fp) {
        fclose(rule_file_fp);
        rule_file_fp = NULL;
    }

    if (vs_create_dir((const char *)nidps_rule_path))
        return VS_ERR;

    rule_file_fp = fopen((const char *)nidps_rule_back_f, "w+");
    if (NULL == rule_file_fp)
        return VS_ERR;

    return VS_OK; 
}

int vs_nidps_rule(void)
{
	struct vs_ep_cfg *ep_cfg = NULL;

    nidps_rcv.cmd = NIDPS_RULE_CMD;
    nidps_rcv.tag = NIDPS_RULE_TAG;
    nidps_rcv.call_flag = 0;
    nidps_rcv.pfunc = nidps_pfunc;
    nidps_rcv.bfunc = nidps_bfunc;
    nidps_rcv.ffunc = nidps_ffunc; 
    nidps_rcv.sfunc = nidps_sfunc; 

	ep_cfg = vs_ep_cfg_get();
	if (NULL == ep_cfg)
		return VS_ERR;

	nidps_rule_path = (char *)(ep_cfg->hidps_rule_path);
	snprintf(nidps_rule_f, sizeof(nidps_rule_f), "%s/%s", (char *)(ep_cfg->nidps_rule_path), NIDPS_RULE_F);
	snprintf(nidps_rule_back_f, sizeof(nidps_rule_back_f), "%s/%s", (char *)(ep_cfg->nidps_rule_path), NIDPS_RULE_BACK_F);

    cur_loop = vs_libev_get_loop();
	if (NULL == cur_loop)
		return VS_ERR;

    if (data_process_reg(&nidps_rcv))
        return VS_ERR;

	ev_timer_init((&nidps_load_rule_timer), nidps_reload_rule, 3.0, 5.0);

    return VS_OK; 
}
