#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "lib/vs_base.h"
#include "lib/aes_whitebox.h"

#include "data/endpoint_conf_data.h"
#include "data/cert_data.h"
#include "data/nidps_default_rule_data.h"
#include "data/nidps_conf_data.h"

#define BLOCK_SIZE	(48)

char cfg_str_encrypt_base64(const char *cfg_str)
{
	size_t len = 0;
	char *buff = NULL;	
	uint8_t iv_or_nonce[16] = {0};
	size_t buff_len = 0;
	char *str = NULL;
	size_t enc_size = 0;
	size_t remain_data = 0;
	size_t per_size = 0;
	char out[BLOCK_SIZE] = {0}; 
	uint8_t start = 1;

	if (NULL == cfg_str)
		return 1;

	len = strlen(cfg_str);
	remain_data = len;

	buff_len = 64*5;
	buff = malloc(buff_len);
	if (NULL == buff) {
		printf("[err]malloc buff fail!\n");
		return 1;
	}
	memset(buff, 0, buff_len);

	str = (char *)cfg_str;
	whitebox_iv_16(iv_or_nonce);

	while (remain_data > 0) {
		if (remain_data > BLOCK_SIZE)
			per_size = BLOCK_SIZE;
		else
			per_size = remain_data;
		
		aes_whitebox_encrypt_ctr(iv_or_nonce, (str+enc_size), per_size, out);
		
		vs_base64_encode(out, per_size, buff, buff_len);
		remain_data -= per_size;
		enc_size += per_size;
		
		if (start) {	
			printf("\"%s\\\n", buff);
			start = 0;
		} else {
			if (remain_data > 0)
				printf("%s\\\n", buff);
			else
				printf("%s\";\n", buff);
		}

		
		memset(buff, 0, buff_len);
	}

	printf("\n\n\n\n");
	free(buff);

	return 0;
}

void usage()
{
	printf("\n\n\t usage: conf_data-crypt2base64 [endpoint | epclientcert | epservercert | nidps | rulenidps]\n\n");
	printf("\n\t\t conf_data-crypt2base64 endpoint\n");
	printf("\t\t\t endpoint bin crypt config. eg: remote socket addr/cpu limit etc.\n");
	printf("\n\t\t conf_data-crypt2base64 epclientcert\n");
	printf("\t\t\t endpoint client(conect SOC) socket cert-kit.\n");
	printf("\n\t\t conf_data-crypt2base64 epservercert\n");
	printf("\t\t\t endpoint server(agent to SOC) socket cert-kit.\n");
	printf("\n\t\t conf_data-crypt2base64 nidps\n");
	printf("\t\t\t nidps cfg. eg: *.yaml/*classification/*reference/*threshold\n");
	printf("\n\t\t conf_data-crypt2base64 rulenidps\n");
	printf("\t\t\t nidps default idps rules\n");
}

int main(int argc, char *argv[])
{
	size_t len = 0;

	if (argc != 2) {
		usage();
		return 1;
	}

	len = strlen(argv[1]);
	if ((len == strlen("endpoint")) && 0 == strncmp("endpoint", argv[1], len)) {
	
		printf("#ifndef _ENDPOINT_CONF_BUILTIN_DATA_H_\n");
		printf("#define _ENDPOINT_CONF_BUILTIN_DATA_H_\n");
		
		printf("/*******************endpoint conf encrypt to base64*********************/\n");
		printf("const char *endpoint_cfg = ");
		cfg_str_encrypt_base64(endpoint_cfg_json);
		
		printf("#endif\n");

	} else if ((len == strlen("nidps")) && 0 == strncmp("nidps", argv[1], len)) {

		printf("#ifndef _NIDPS_CONF_BUILTIN_DATA_H_\n");
		printf("#define _NIDPS_CONF_BUILTIN_DATA_H_\n");
		
		printf("/*******************yaml encrypt to base64*********************/\n");
		printf("const char *yaml_cfg = ");
		cfg_str_encrypt_base64(nidps_cfg_yaml);

		printf("/***************classification encrypt to base64****************/\n");
		printf("const char *class_str = ");
		cfg_str_encrypt_base64(nidps_classification_conf);

		printf("/*******************reference encrypt to base64*****************/\n");
		printf("const char *ref_str = ");
		cfg_str_encrypt_base64(nidps_reference_conf);

		printf("/*****************threshold encrypt to base64*******************/\n");
		printf("const char *thresh_str = ");
		cfg_str_encrypt_base64(nidps_threshold_conf);

		printf("#endif\n");
	} else if ((len == strlen("epclientcert")) && 0 == strncmp("epclientcert", argv[1], len)) {
		printf("#ifndef _ENDPOINT_CERT_BUILTIN_DATA_H_\n");
		printf("#define _ENDPOINT_CERT_BUILTIN_DATA_H_\n");
		
		printf("/*******************ca encrypt to base64*********************/\n");
		printf("const char *ca_str = ");
		cfg_str_encrypt_base64(ca_str);

		printf("/*******************client cert encrypt to base64*********************/\n");
		printf("const char *client_cert_str = ");
		cfg_str_encrypt_base64(client_cert_str);

		printf("/*******************client_xstr encrypt to base64*********************/\n");
		printf("const char *client_xstr = ");
		cfg_str_encrypt_base64(client_xstr);

		printf("#endif\n");
	} else if ((len == strlen("rulenidps")) && 0 == strncmp("rulenidps", argv[1], len)) {
		printf("#ifndef _NIDPS_RULE_BUILTIN_DATA_H_\n");
		printf("#define _NIDPS_RULE_BUILTIN_DATA_H_\n");
		
		printf("/*******************default rule crypt to base64*********************/\n");
		printf("const char *default_rule_str = ");
		cfg_str_encrypt_base64(nidps_default_rule_data);

		printf("#endif\n");
	} else if ((len == strlen("epservercert")) && 0 == strncmp("epservercert", argv[1], len)) {
		printf("#ifndef _EPSERVERCERT_BUILTIN_DATA_H_\n");
		printf("#define _EPSERVERCERT_BUILTIN_DATA_H_\n");
		
		printf("/*******************ca encrypt to base64*********************/\n");
		printf("const char *server_ca_str = ");
		cfg_str_encrypt_base64(server_ca_str);

		printf("/*******************server cert encrypt to base64*********************/\n");
		printf("const char *server_cert_str = ");
		cfg_str_encrypt_base64(server_cert_str);

		printf("/*******************server_xstr encrypt to base64*********************/\n");
		printf("const char *server_xstr = ");
		cfg_str_encrypt_base64(server_xstr);

		printf("#endif\n");

	} else {
		usage();
	}

	return 0;
}
