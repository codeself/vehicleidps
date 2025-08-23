#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#include "crypto_engine.h"
#include "aes_whitebox.h"

static unsigned char vs_crypto_whitebox_encrypt(struct crypto_engine *ce,
												uint8_t *in, uint32_t in_len,
												uint8_t *out, uint32_t out_len)
{
	uint32_t remain_len = 0;
	uint32_t per_len = 0;
	uint32_t encrypt_len = 0;

	remain_len = in_len;
	
	while (remain_len > 0) {
		if (0 == ce->para->line_size ||
			remain_len < ce->para->line_size)
			per_len = remain_len;
		else
			per_len = ce->para->line_size;

		if (ALG_MODE_CTR == ce->para->mode)
			aes_whitebox_encrypt_ctr(ce->para->iv, (in+encrypt_len), per_len, out);
		else if (ALG_MODE_OFB == ce->para->mode)
			aes_whitebox_encrypt_ofb(ce->para->iv, (in+encrypt_len), per_len, out);
		else
			aes_whitebox_encrypt_cfb(ce->para->iv, (in+encrypt_len), per_len, out);

		remain_len -= per_len;
		encrypt_len += per_len;

		if (ce->para->line_callback)
			ce->para->line_callback(out, per_len);
	}

	return CRYPTO_OK;
}

static unsigned char vs_crypto_whitebox_decrypt(struct crypto_engine *ce,
												uint8_t *in, uint32_t in_len,
												uint8_t *out, uint32_t out_len)
{
	uint32_t block = 0;
	uint32_t decrypt_len = 0;

	if (0 == ce->para->line_size) {
		aes_whitebox_decrypt_ctr(ce->para->iv, (const uint8_t*)in, in_len, (uint8_t *)out);

		return CRYPTO_OK;
	}
	
	while (decrypt_len < in_len) {
		if (in_len > (decrypt_len + ce->para->line_size))
			block = ce->para->line_size;
		else
			block = in_len - decrypt_len;
	
		if (ALG_MODE_CTR == ce->para->mode)
			aes_whitebox_decrypt_ctr(ce->para->iv, (const uint8_t*)(in+decrypt_len), block, (uint8_t *)(out+decrypt_len));
		else if (ALG_MODE_OFB == ce->para->mode)
			aes_whitebox_decrypt_ofb(ce->para->iv, (const uint8_t*)(in+decrypt_len), block, (uint8_t *)(out+decrypt_len));
		else
			aes_whitebox_decrypt_cfb(ce->para->iv, (const uint8_t*)(in+decrypt_len), block, (uint8_t *)(out+decrypt_len));
	
		decrypt_len += block;
	}
	
	return CRYPTO_OK;
}

static unsigned char vs_crypto_whitebox_crypto(struct crypto_engine *ce,
												uint8_t *in, uint32_t in_len,
												uint8_t *out, uint32_t out_len)
{
	if (NULL == in ||
		NULL == out ||
		NULL == ce ||
		NULL == ce->para)
		return CRYPTO_UPDATE_PARA_NULL;

	if (0 == out_len ||
		0 == in_len ||
		out_len < in_len ||
		(ce->para->line_size > 0 && out_len < ce->para->line_size))
		return CRYPTO_UPDATE_LEN_NULL;

	if (OP_ENCRYPT == ce->para->op)
		vs_crypto_whitebox_encrypt(ce, in, in_len, out, out_len);
	else
		vs_crypto_whitebox_decrypt(ce, in, in_len, out, out_len);

	return CRYPTO_OK;
}

static char vs_crypto_init_whitebox(struct crypto_engine *ce)
{
	uint8_t flag = 0;
	uint16_t i = 0;
	uint16_t iv_size = 0;

	if ((OP_ENCRYPT != ce->para->op) &&
		(OP_DECRYPT != ce->para->op))
		return CRYPTO_OP_ERR;

	if (ALG_AES == ce->para->alg) {
		if ((ALG_MODE_CTR != ce->para->mode) &&
			(ALG_MODE_OFB != ce->para->mode) &&
			(ALG_MODE_CFB != ce->para->mode)) {
			return CRYPTO_MODE_UNSUPPORT;
		}
	} else {
		return CRYPTO_ALG_UNSUPPORT;
	}

	iv_size = sizeof(ce->para->iv)/sizeof(ce->para->iv[0]);
	for (i = 0; i < iv_size; i++) {
		if (ce->para->iv[i]) {
			flag = 1;
			break;
		}
	}

	if (0 == flag)	
		whitebox_iv_16(ce->para->iv);

	ce->update = vs_crypto_whitebox_crypto;
	ce->finish = NULL;

	return CRYPTO_OK;
}

char crypto_engine_init(struct crypto_engine *ce)
{
	if (NULL == ce || NULL == ce->para)
		return CRYPTO_ERR;

	switch (ce->para->type) {
	case CRYPTO_WHITEBOX:
		return vs_crypto_init_whitebox(ce);
	case CRYPTO_TEE:
		return CRYPTO_ENGINE_UNSUPPORT;
	case CRYPTO_HSM:
		return CRYPTO_ENGINE_UNSUPPORT;
	default:
		return CRYPTO_ENGINE_UNSUPPORT;
	}

	return CRYPTO_OK;
}
