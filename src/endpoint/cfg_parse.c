#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>

#include "comm.h"
#include "vs_base.h"
#include "cfg_parse.h"
#include "jansson.h"
#include "crypto_engine.h"
#include "endpointconf-builtin-data.h"

static struct vs_ep_cfg cfg;

int vs_cfg_parse_json(char *text, size_t size)
{
	int ret = VS_ERR;
	json_t *json = NULL;
	json_t *json_item = NULL;
	json_error_t error;
	const char *js_string_value = NULL;
	long js_int_value = 0;

	if (NULL == text
		|| size <= 0 || size > VS_EP_CFG_FILE_MAX_SIZE)
		return VS_ERR;

	memset(&error, 0, sizeof(json_error_t));
	json = json_loadb(text, size, 0, &error);
	if (NULL == json)
		return VS_ERR;

	//addr len max 255
	json_item = json_object_get(json, REMOTE_ADDR_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_SERVER_MAX_LEN)
				goto out;

			snprintf(cfg.remote_addr, VS_SERVER_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//PORT
	json_item = json_object_get(json, REMOTE_PORT_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.remote_port = json_integer_value(json_item);
			if (cfg.remote_port < 0 || cfg.remote_port > 65535)
				goto out;
		} else {
			goto out;
		}
	}

	//LISTEN IP
	json_item = json_object_get(json, LISTEN_ADDR_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_SERVER_MAX_LEN)
				goto out;

			snprintf(cfg.listen_addr, VS_SERVER_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//LISTEN PORT
	json_item = json_object_get(json, LISTEN_PORT_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.listen_port = json_integer_value(json_item);
			if (cfg.listen_port < 0 || cfg.listen_port > 65535)
				goto out;
		} else {
			goto out;
		}
	}

	//heartbeat_max_times
	json_item = json_object_get(json, HB_MAX_TIMES_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.heartbeat_max_times = json_integer_value(json_item);
			if (cfg.heartbeat_max_times < 10)
				goto out;
		} else {
			goto out;
		}
	}

	//heartbeat_interval
	json_item = json_object_get(json, HB_INTERVA_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.heartbeat_interval = json_integer_value(json_item);
			if (cfg.heartbeat_interval < 10)
				goto out;
		} else {
			goto out;
		}
	}

	//mem_max
	json_item = json_object_get(json, MEM_MAX_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.mem_max = json_integer_value(json_item);
			if (cfg.mem_max < 20 || cfg.mem_max > 100)
				goto out;
			
			cfg.mem_max = cfg.mem_max * 1024 * 1024;
		} else {
			goto out;
		}
	}

	//cpu_max
	json_item = json_object_get(json, CPU_MAX_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.cpu_max = json_integer_value(json_item);
			if (cfg.cpu_max < 1 || cfg.cpu_max > 20)
				goto out;

			//ms		
			cfg.cpu_max = cfg.cpu_max * 1000;
		} else {
			goto out;
		}
	}

    //blk_rbps
	json_item = json_object_get(json, BLK_RBPS_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.blk_rbps = json_integer_value(json_item);
			if (cfg.blk_rbps < 1 || cfg.blk_rbps > 10)
				goto out;

            cfg.blk_rbps *= (1024 * 1024);
		} else {
			goto out;
		}
	}

    //blk_wbps
	json_item = json_object_get(json, BLK_WBPS_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.blk_wbps = json_integer_value(json_item);
			if (cfg.blk_wbps < 1 || cfg.blk_wbps > 10)
				goto out;
            
            cfg.blk_wbps *= (1024 * 1024);
		} else {
			goto out;
		}
	}

    //disk part
	json_item = json_object_get(json, DISK_PART_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_PATH_MAX_LEN)
				goto out;

			snprintf(cfg.disk_part, VS_PATH_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//run log level
	json_item = json_object_get(json, RUN_LOG_LEVEL_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.run_log_level = json_integer_value(json_item);

		} else {
			goto out;
		}
	}

	//run_log_max
	cfg.run_log_max = VS_EP_LOG_FILE_MAX_SIZE;	
	json_item = json_object_get(json, RUN_LOG_MAX_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.run_log_max = json_integer_value(json_item);
			if (cfg.run_log_max < 1 || cfg.run_log_max > 20)
				goto out;

			cfg.run_log_max = (cfg.run_log_max * 1024 * 1024);
		} else {
			goto out;
		}
	}

	//run_log_path
	json_item = json_object_get(json, RUN_LOG_PATH_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_PATH_MAX_LEN)
				goto out;

			snprintf(cfg.run_log_path, VS_PATH_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//run_log_file
	json_item = json_object_get(json, RUN_LOG_FILE_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_PATH_MAX_LEN)
				goto out;

			snprintf(cfg.run_log_file, VS_PATH_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//offline_event_max	
	json_item = json_object_get(json, OFFLINE_EVENT_MAX_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.offline_event_max = json_integer_value(json_item);
			if (cfg.offline_event_max < 1 || cfg.offline_event_max > 20)
				goto out;

			cfg.offline_event_max = (cfg.offline_event_max * 1024 * 1024); 
		} else {
			goto out;
		}
	}

	//offline_evnet_expire
	json_item = json_object_get(json, OFFLINE_EVENT_EXPIRE_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.offline_event_expire = json_integer_value(json_item);
			if (cfg.offline_event_expire < 180)
				goto out;
		} else {
			goto out;
		}
	}

	//offline_log_path
	json_item = json_object_get(json, OFFLINE_EVENT_PATH_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_PATH_MAX_LEN)
				goto out;

			snprintf(cfg.offline_event_path, VS_PATH_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}
	
	//domain
	json_item = json_object_get(json, DOMAIN_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_CPT_MAX_LEN)
				goto out;

			snprintf(cfg.domain, VS_CPT_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//control unit
	json_item = json_object_get(json, CONTROL_UNIT_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_CPT_MAX_LEN)
				goto out;

			snprintf(cfg.control_unit, VS_CPT_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//listen use tls
	json_item = json_object_get(json, LISTEN_USE_TLS_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.listen_use_tls = json_integer_value(json_item);
		} else {
			goto out;
		}
	}
	 
	//sock_type
	json_item = json_object_get(json, SOCK_TYPE_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.sock_type = json_integer_value(json_item);
			if (cfg.sock_type < SOCK_TYPE_ECLIENT || cfg.sock_type > SOCK_TYPE_ICLIENT)
				goto out;
		} else {
			goto out;
		}
	}

	//event compress
	json_item = json_object_get(json, COMPRESS_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.event_compress = json_integer_value(json_item);
		} else {
			goto out;
		}
	}

	//nidps_rule_path
	json_item = json_object_get(json, NIDPS_RULE_PATH_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_PATH_MAX_LEN)
				goto out;

			snprintf(cfg.nidps_rule_path, VS_PATH_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//hidps_rule_path
	json_item = json_object_get(json, HIDPS_RULE_PATH_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) >= VS_PATH_MAX_LEN)
				goto out;

			snprintf(cfg.hidps_rule_path, VS_PATH_MAX_LEN, "%s", js_string_value);
		} else {
			goto out;
		}
	}

	//internal client max, default 8
	cfg.internal_client_max = INTERNAL_CLIENT_MAX_DEFAULT;
	json_item = json_object_get(json, ICLIENT_NUM_MAX_KEY);
	if (json_item) {
		if (json_is_integer(json_item)) {
			cfg.internal_client_max = json_integer_value(json_item);
			//client max 15, Reserve one for sever sock-fd(epoll)
			if (cfg.internal_client_max >= INTERNAL_CLIENT_MAX)
				goto out;

		} else {
			goto out;
		}
	}

	//dev unique id
	json_item = json_object_get(json, DEV_UNIQUE_ID_KEY);
	if (json_item) {
		if (json_is_string(json_item)) {
			js_string_value = json_string_value(json_item);
			if (strlen(js_string_value) > DEV_UNIQUE_ID_LEN)
				goto out;
			
			memcpy((void *)(cfg.dev_uid), (const void *)js_string_value, strlen(js_string_value));

		} else {
			goto out;
		}
	}

	ret = VS_OK;
out:
	json_decref(json);

	return ret;
}

int vs_cfg_parse(void)
{
	size_t base64str_len = 0;
	size_t cipher_len;
	char *out = NULL;
	char *cipher = NULL;
	int ret = 0;
	struct crypto_para cytp;
	struct crypto_engine cyte;

	base64str_len = strlen(endpoint_cfg);
	cipher = malloc(base64str_len);
	if (NULL == cipher)
		return VS_ERR;

	cipher_len = vs_base64_decode((const unsigned char *)endpoint_cfg,
									(unsigned int)base64str_len,
									(unsigned char *)cipher,
									(unsigned int)base64str_len);

	if (cipher_len <= 0) {
		free(cipher);
		return VS_ERR;
	}

	out = malloc(cipher_len);
	if (NULL == out) {
		free(cipher);
		return VS_ERR;
	}

	memset(&cytp, 0, sizeof(struct crypto_para));
	cytp.type = CRYPTO_WHITEBOX;
	cytp.op = OP_DECRYPT;
	cytp.alg = ALG_AES;
	cytp.mode = ALG_MODE_CTR;
	cytp.line_size = 48;

	cyte.para = &cytp;
	if (crypto_engine_init(&cyte)) {
		free(cipher);
		free(out);
		return VS_ERR;
	}

	if (cyte.update(&cyte, cipher, cipher_len, out, cipher_len)) {
		free(cipher);
		free(out);
		return VS_ERR;
	}

	memset(&cytp, 0, sizeof(struct crypto_para));
	memset(cipher, 0, base64str_len);
	free(cipher);

	ret = vs_cfg_parse_json(out, cipher_len);

	memset(out, 0, cipher_len);
	free(out);

	return ret;
}

struct vs_ep_cfg* vs_ep_cfg_get()
{
	return &cfg;
}
