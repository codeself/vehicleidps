/* 
 * Copyright (c) hibiscus
 *
 * vehicle security
 *
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <ctype.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/mman.h>
//make-build-head
#define VS_LOCK_MEM_MAX		(1024*1024)

#include "vs_base.h"

uint8_t vs_create_dir(const char *path)
{
	size_t i = 0;
	size_t path_len = 0;
	char path_cache[VS_BASE_DIR_MAX_LEN] = {0};

	if (NULL == path)
		return VS_BASE_ERR;

	path_len = strlen(path);
	/* maybe append "/" */
	if (path_len >= (VS_BASE_DIR_MAX_LEN - 1))
		return VS_BASE_ERR;

	strncpy(path_cache, path, VS_BASE_DIR_MAX_LEN);
	if ('/' != path_cache[path_len-1]) {
		path_cache[path_len] = '/';
		path_len++;
	}

	/* skip first char, maybe "/" */
	for (i = 1; i < path_len; i++ ) {
		if ('/' != path_cache[i])
			continue;

		path_cache[i] = 0;
		/* path exist */
		if (0 == access(path_cache, F_OK)) {
			path_cache[i] = '/';
			continue;
		}

		if (mkdir(path_cache, 0660))
			return VS_BASE_ERR;

		path_cache[i] = '/';
	}

	return VS_BASE_OK;
}

uint8_t vs_isspace(int c)
{
	if (c == ' ' 
		|| c == '\f'
		|| c == '\n'
		|| c == '\r'
		|| c == '\t'
		|| c == '\v')
		return 1;

	return 0;
}


uint64_t vs_htonll(uint64_t val)
{
	return (((uint64_t) htonl(val)) << 32) + htonl(val >> 32);
}

uint64_t vs_ntohll(uint64_t val)
{
	return (((uint64_t) ntohl(val)) << 32) + ntohl(val >> 32);
}

uint8_t vs_ip_addr_valid(const char *ip_str)
{
	int ret = 0;
	unsigned char buf[sizeof(struct in6_addr)] = {0};

	if (NULL == ip_str)	
		return VS_BASE_ERR;

	ret = inet_pton(AF_INET, ip_str, buf);
	if (1 != ret) {
		ret = inet_pton(AF_INET6, ip_str, buf);
		if (1 != ret)
			return VS_BASE_ERR;
	}

	return VS_BASE_OK;
}

uint8_t vs_ip_addr_trans(uint8_t family, const char *ip_str,
							struct in_addr *ipv4_addr,
							struct in6_addr *ipv6_addr)
{
	int ret = 0;

	if (NULL == ip_str)
		return VS_BASE_ERR;

	if (AF_INET == family) {
		if (NULL == ipv4_addr)
			return VS_BASE_ERR;

		ret = inet_pton(AF_INET, ip_str, ipv4_addr);
		if (1 != ret)
			return VS_BASE_ERR;

	} else if (AF_INET6 == family) {
		if (NULL == ipv6_addr)
			return VS_BASE_ERR;

		ret = inet_pton(AF_INET6, ip_str, ipv6_addr);
		if (1 != ret)
			return VS_BASE_ERR;

	} else {
		return VS_BASE_ERR;
	}

	return VS_BASE_OK;
}

uint8_t vs_str_all_digit(const char *str)
{
	size_t i = 0;
	size_t str_len = 0;
	char *cache = (char *)str;

	if (NULL == str)
		return VS_BASE_ERR;

	str_len = strlen(str);
	for (i = 0; i < str_len; i++) {
		if (0 == isdigit(*cache))
			return VS_BASE_ERR;

		cache++;
	}

	return VS_BASE_OK;
}

int vs_random_str(uint8_t *out, uint32_t out_size, uint32_t out_len)
{
	int i = 0;
	int rand_num = 0;

	if (out_len > out_size)
		return VS_BASE_ERR;

	if (NULL == out)
		return VS_BASE_ERR;
	
	srand((unsigned)time(NULL));	
	for (i = 0; i < (int)out_len; i++) {
		rand_num = rand() % 3;
		
		if (0 == rand_num)
			out[i] = 'A' + rand() % 26;
		else if (1 == rand_num)
			out[i] = 'a' + rand() % 26;
		else if (2 == rand_num)
			out[i] = '0' + rand() % 10;
		else
			out[i] = '=';	
	}

	return VS_BASE_OK;
}

int vs_get_file_size(char *file)
{
	int fd;
	struct stat istat;

	if (NULL == file)
		return VS_BASE_ERR_1;

	fd = open(file, O_RDONLY, S_IRUSR);
	if( fd < 0 )
		return VS_BASE_ERR_1;

	fstat(fd, &istat);

	if (fd > 0)
		close(fd);

	return istat.st_size;
}

//CAP_IPC_LOCK
void* vs_malloc_lock_mem(int mem_size)
{
	size_t index = 0;;
	size_t page_size = getpagesize();
	char *mem = NULL;

	if (mem_size > VS_LOCK_MEM_MAX
		|| mem_size <= 0)
		return NULL;

	mem = malloc(mem_size);
	if (NULL == mem)
		return NULL;

	for (index = 0; index < mem_size; index += page_size)
		mem[index] = 0;

	return (void *)mem;
}

int vs_free_lock_mem(void *ptr, int mem_size)
{
	if (NULL == ptr)
		return VS_BASE_ERR;

	if (mem_size > VS_LOCK_MEM_MAX
		|| mem_size <= 0)
		return VS_LOCK_MEM_SIZE_ERR;

	memset(ptr, 0, mem_size);

	if (munlock(ptr, mem_size))
		return VS_BASE_ERR;

	free(ptr);	
}

#define BASE64_PAD '='
#define BASE64DE_FIRST '+'
#define BASE64DE_LAST 'z'

/* BASE 64 encode table */
static const char base64en[] = {
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H',
    'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
    'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X',
    'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
    'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n',
    'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
    'w', 'x', 'y', 'z', '0', '1', '2', '3',
    '4', '5', '6', '7', '8', '9', '+', '/',
};

/* ASCII order for BASE 64 decode, 255 in unused character */
static const unsigned char base64de[] = {
    /* nul, soh, stx, etx, eot, enq, ack, bel, */
       255, 255, 255, 255, 255, 255, 255, 255,

    /*  bs,  ht,  nl,  vt,  np,  cr,  so,  si, */
       255, 255, 255, 255, 255, 255, 255, 255,

    /* dle, dc1, dc2, dc3, dc4, nak, syn, etb, */
       255, 255, 255, 255, 255, 255, 255, 255,

    /* can,  em, sub, esc,  fs,  gs,  rs,  us, */
       255, 255, 255, 255, 255, 255, 255, 255,

    /*  sp, '!', '"', '#', '$', '%', '&', ''', */
       255, 255, 255, 255, 255, 255, 255, 255,

    /* '(', ')', '*', '+', ',', '-', '.', '/', */
       255, 255, 255,  62, 255, 255, 255,  63,

    /* '0', '1', '2', '3', '4', '5', '6', '7', */
        52,  53,  54,  55,  56,  57,  58,  59,

    /* '8', '9', ':', ';', '<', '=', '>', '?', */
        60,  61, 255, 255, 255, 255, 255, 255,

    /* '@', 'A', 'B', 'C', 'D', 'E', 'F', 'G', */
       255,   0,   1,  2,   3,   4,   5,    6,

    /* 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', */
         7,   8,   9,  10,  11,  12,  13,  14,

    /* 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', */
        15,  16,  17,  18,  19,  20,  21,  22,

    /* 'X', 'Y', 'Z', '[', '\', ']', '^', '_', */
        23,  24,  25, 255, 255, 255, 255, 255,

    /* '`', 'a', 'b', 'c', 'd', 'e', 'f', 'g', */
       255,  26,  27,  28,  29,  30,  31,  32,

    /* 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', */
        33,  34,  35,  36,  37,  38,  39,  40,

    /* 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', */
        41,  42,  43,  44,  45,  46,  47,  48,

    /* 'x', 'y', 'z', '{', '|', '}', '~', del, */
        49,  50,  51, 255, 255, 255, 255, 255
};

int vs_base64_encode(const unsigned char *in, unsigned int inlen, unsigned char *out, unsigned int out_mem_size)
{
    int s;
    unsigned int i;
    unsigned int j;
    unsigned char c;
    unsigned char l;

	if ((0 == inlen) || (out_mem_size*10 < inlen*15))
		return BASE64_MEM_LESS;
	
    s = 0;
    l = 0;
    for (i = j = 0; i < inlen; i++) {
        c = in[i];

        switch (s) {
        case 0:
            s = 1;
            out[j++] = base64en[(c >> 2) & 0x3F];
            break;
        case 1:
            s = 2;
            out[j++] = base64en[((l & 0x3) << 4) | ((c >> 4) & 0xF)];
            break;
        case 2:
            s = 0;
            out[j++] = base64en[((l & 0xF) << 2) | ((c >> 6) & 0x3)];
            out[j++] = base64en[c & 0x3F];
            break;
        }
        l = c;
    }

    switch (s) {
    case 1:
        out[j++] = base64en[(l & 0x3) << 4];
        out[j++] = BASE64_PAD;
        out[j++] = BASE64_PAD;
        break;
    case 2:
        out[j++] = base64en[(l & 0xF) << 2];
        out[j++] = BASE64_PAD;
        break;
    }

    out[j] = 0;

    return j;
}

int vs_base64_decode(const unsigned char *in, unsigned int inlen, unsigned char *out, unsigned int out_mem_size)
{
    unsigned int i;
    unsigned int j;
    unsigned char c;

    //inlen err; must be a multiple of 4
    if (inlen & 0x3)
        return BASE64_LEN_ERR;

	if (out_mem_size *12 < inlen *10)
		return BASE64_MEM_LESS;

    for (i = j = 0; i < inlen; i++) {
        if (in[i] == BASE64_PAD)
            break;
        
        if (in[i] < BASE64DE_FIRST
            || in[i] > BASE64DE_LAST)
            return 0;

        c = base64de[(unsigned char)in[i]];
        if (c == 255)
            return 0;

        switch (i & 0x3) {
        case 0:
            out[j] = (c << 2) & 0xFF;
            break;
        case 1:
            out[j++] |= (c >> 4) & 0x3;
            out[j] = (c & 0xF) << 4; 
            break;
        case 2:
            out[j++] |= (c >> 2) & 0xF;
            out[j] = (c & 0x3) << 6;
            break;
        case 3:
            out[j++] |= c;
            break;
        }
    }

    return j;
}
