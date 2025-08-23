#ifndef _VS_QUEUE_MNG_H_
#define _VS_QUEUE_MNG_H_
#include "queue.h"

enum queue_level {
    VS_QUEUE_PRI_H,
    VS_QUEUE_PRI_M,
    VS_QUEUE_PRI_L,
    VS_QUEUE_PRI_END
};

#define MSG_SEND_NUM_PRI_H	5
#define MSG_SEND_NUM_PRI_M	3
#define MSG_SEND_NUM_PRI_L	1

int vs_queue_init();
queue_t* vs_queue_get(unsigned char index);

#endif
