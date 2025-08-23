#include "vs_base.h"
#include "crypto_engine.h"
#include "conf-builtin.h"
#include "nidpsconf-builtin-data.h"

char *GetBuiltinConf(uint8_t type, uint32_t *len)
{
	char *base64str = NULL;
	size_t base64str_len = 0;
	char *cipher = NULL;
	int cipher_len = 0;
	char *out = NULL;
	struct crypto_para cytp;
	struct crypto_engine cyte;

	if (NULL == len)
		return NULL;

	if (YAML_BUILTIN == type)
		base64str = (char *)yaml_cfg;
	else if (CLASS_BUILTIN == type)
		base64str = (char *)class_str;
	else if (REF_BUILTIN == type)
		base64str = (char *)ref_str;
	else if (THRESH_BUILTIN == type)
		base64str = (char *)thresh_str;
	else
		return NULL;

	base64str_len = strlen(base64str);
	cipher = malloc(base64str_len);
	if (NULL == cipher)
		return NULL;

	memset(cipher, 0, base64str_len);
	cipher_len = vs_base64_decode((const unsigned char *)base64str,
									(unsigned int)base64str_len,
									(unsigned char *)cipher,
									(unsigned int)base64str_len);

	if (cipher_len <= 0) {
		free(cipher);
		return NULL;
	}

	out = malloc(cipher_len);
	if (NULL == out) {
		free(cipher);
		return NULL;
	}

	memset(out, 0, cipher_len);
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
	    return NULL;
	}

	if (cyte.update(&cyte, (uint8_t *)cipher, cipher_len, (uint8_t *)out, cipher_len)) {
		free(cipher);
		free(out);
		return NULL;
	}
    
	free(cipher);
	*len = cipher_len;
	memset(&cytp, 0, sizeof(struct crypto_para));

	return out;	
}
