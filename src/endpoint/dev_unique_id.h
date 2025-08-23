#ifndef _DEV_UNIQUE_ID_H_
#define _DEV_UNIQUE_ID_H_

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#include "vsbase.h"

/* 
 * VIN len 17
 * If a non-VIN code is used as the unique code,
 *   the number less than 17 bytes is followed by 0,
 *   and more than 17 bits can be intercepted.
 */
#define DEV_UNIQUE_ID_LEN		17
struct dev_unique_id {
	char id[DEV_UNIQUE_ID_LEN];
};

char vs_dev_uid_init(void);
struct dev_unique_id* vs_get_dev_uid(void);

#endif
