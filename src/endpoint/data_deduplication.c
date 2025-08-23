#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>

#include "vsbase.h"
#include "hashtable.h"
#include "data_deduplication.h"

#define DEDUP_HT_SIZE				512

#define DEDUP_CHECK_INTERVAL		10
#define DEDUP_DATA_TIMEOUT			600
#define DEDUP_DATA_WALK_NUM_MAX		256

#define DEDUP_DATA_MAX_SIZE			(16*1024)
#define DEDUP_DATA_KEY_MAX_SIZE		(1*1024)

struct data_dedup_head {
	size_t value_len;
	uint8_t mem_magic[8];
	uint8_t timestamp[8];
	dedup_cb_before_free cb;
};

static uint8_t mem_magic[8] = {0x01, 0x1f, 0xab, 0x3e,
						0x25, 0x39, 0x3c, 0x50};

static hashtable_t *ht_data_dedup = NULL;

void *data_dedup_malloc(size_t data_len, dedup_cb_before_free cb)
{
	uint8_t *data = NULL;
	struct data_dedup_head *data_head = NULL;
	time_t timestamp = time(NULL);

	if (data_len > DEDUP_DATA_MAX_SIZE)
		return NULL;

	data = malloc(sizeof(struct data_dedup_head) + data_len);
	if (NULL == data)
		return NULL;
	
	data_head = (struct data_dedup_head *)data;
	memcpy(data_head->mem_magic, mem_magic, 8);
	*(uint64_t *)(data_head->timestamp) = timestamp;
	data_head->cb = cb;

	return (void *)(data + sizeof(struct data_dedup_head));	
}

static void data_dedup_free(void *data)
{
	if (NULL == data)
		return;

	free((void *)((uint8_t *)data - sizeof(struct data_dedup_head)));
}

void *data_dedup_ht_get(void *key, size_t klen)
{
	if (NULL == ht_data_dedup
		|| NULL == key
		|| klen <=0
		|| klen > DEDUP_DATA_KEY_MAX_SIZE)
		return NULL;

	return ht_get(ht_data_dedup, key, klen, NULL);	
}

int data_dedup_ht_set(void *key, size_t klen, void *data, size_t dlen)
{
	struct data_dedup_head *data_head = NULL;

	if (NULL == key
		|| klen > DEDUP_DATA_KEY_MAX_SIZE
		|| NULL == data
		|| dlen <= sizeof(mem_magic))
		return -1; 
	
	data_head = (struct data_dedup_head *)(((uint8_t *)data) - sizeof(struct data_dedup_head));

	if (memcmp(mem_magic, data_head->mem_magic, 8))
		return -1;
	
	return ht_set(ht_data_dedup, key, klen, data, dlen);
}

int data_dedup_active(void *value)
{
	struct data_dedup_head *data_head = NULL;
	time_t timestamp = time(NULL);

	if (NULL == value)
		return -1;

	data_head = (struct data_dedup_head *)((uint8_t *)value - sizeof(struct data_dedup_head));
	*(uint64_t *)(data_head->timestamp) = timestamp;

	return 0;
}

ht_iterator_status_t vs_data_dedup_timeout_free(hashtable_t *table, void *value, size_t vlen,
													void *key, size_t klen,void *user)
{
	struct data_dedup_head *data_head = NULL;
	time_t timestamp = time(NULL);

	if (NULL == table
		|| NULL == value
		|| NULL == key)
		return HT_ITERATOR_CONTINUE;

	data_head = (struct data_dedup_head *)((uint8_t *)value - sizeof(struct data_dedup_head));
	if (timestamp < *(uint64_t *)(data_head->timestamp))
		return HT_ITERATOR_REMOVE;

	if (timestamp >= (*(uint64_t *)(data_head->timestamp) + DEDUP_DATA_TIMEOUT)) {
		if (data_head->cb)
			data_head->cb(key, klen, value, vlen);

		return HT_ITERATOR_REMOVE;
	}

	return HT_ITERATOR_CONTINUE;	
}

/*
 * To avoid long processing times when dealing with large amounts of data,
 * a maximum of DEDUP_DATA_WALK_NUM_MAX data entries will be checked at a loop.
 **/
static void *ht_data_dedup_timeout_check(void *arg)
{
	size_t list_index = 0;
	int walk_num_once= 32;
	int walk_end_index = 0;

	walk_end_index = list_index + walk_num_once;

	while (1) {
		sleep(10);
		
		if (ht_data_dedup) {
			/* walk 32 list, once */
			for (; list_index < walk_end_index; list_index++) {
				ht_list_foreach_value_with_key(ht_data_dedup, list_index,
											vs_data_dedup_timeout_free, NULL);
			}
			
			walk_end_index += walk_num_once;

			/* table(ht_data_dedup) foreach finish, reset list_index */
			if (list_index >= DEDUP_HT_SIZE) {
				list_index = 0;
				walk_end_index = list_index + walk_num_once;
			}
		}
	}
}

int vs_data_dedup_init(void)
{
	int ret = 0;
	pthread_t tid;
	
	/* 512 linked lists, data more dispersed */
	ht_data_dedup = ht_create(DEDUP_HT_SIZE, 0, data_dedup_free);
	if (NULL == ht_data_dedup)
		return VS_ERR;

	ret = pthread_create(&tid, NULL, ht_data_dedup_timeout_check, NULL);
	if (ret) {
		ht_destroy(ht_data_dedup);
		ht_data_dedup = NULL;
		return VS_ERR;
	}

	return VS_OK;
}
