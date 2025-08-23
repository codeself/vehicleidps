#ifndef _DATA_DEDUPLICATON_H_
#define _DATA_DEDUPLICATON_H_
#include <stdio.h>
#include <stdlib.h>

typedef void (*dedup_cb_before_free)(void *key, size_t klen, void *data, size_t dlen);
int data_dedup_active(void *value);
void *data_dedup_malloc(size_t data_len, dedup_cb_before_free cb);
void *data_dedup_ht_get(void *key, size_t klen);
int data_dedup_ht_set(void *key, size_t klen, void *data, size_t dlen);
int vs_data_dedup_init(void);

#endif
