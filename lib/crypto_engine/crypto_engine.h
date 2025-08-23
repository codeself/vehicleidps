#ifndef _CRYPTO_ENGINE_H_
#define _CRYPTO_ENGINE_H_
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#define OP_ENCRYPT			1
#define OP_DECRYPT			2


#define CRYPTO_WHITEBOX		1
#define CRYPTO_TEE			2
#define CRYPTO_HSM			4


#define ALG_AES				1
#define ALG_MODE_CTR		1			
#define ALG_MODE_OFB		2	
#define ALG_MODE_CFB		3	

#define CRYPTO_OK					0
#define CRYPTO_ERR					1
#define CRYPTO_ENGINE_UNSUPPORT		2
#define CRYPTO_OP_ERR				3
#define CRYPTO_ALG_UNSUPPORT		4
#define CRYPTO_MODE_UNSUPPORT		5
#define CRYPTO_UPDATE_PARA_NULL		6
#define CRYPTO_UPDATE_LEN_NULL		7

struct crypto_para {
	
	/* whitebox | tee | hsm */
	unsigned char type;
	/* encrypt | decrypt */
	unsigned char op;

	/* whitebox */
	int alg;
	int mode;
	uint8_t iv[16];
	/* The length of data processed at a time. 0 is all 
	 * Encryption and decryption must be equal */
	uint16_t line_size;

	/* for encrypt */
	unsigned char (*line_callback)(uint8_t *out, uint32_t per_len);

	/* tee */


	/* hsm */		
};

struct crypto_engine {
	struct crypto_para *para;	
	
	unsigned char (*update)(struct crypto_engine *ce,
							uint8_t *in, uint32_t in_len,
							uint8_t *out, uint32_t out_len);

	unsigned char (*finish)(void);
};

char crypto_engine_init(struct crypto_engine *ce);

#endif
