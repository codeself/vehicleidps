#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h> 

#include "comm.h"
#include "nidps.h"

extern int vs_nidps_eth_init(void);
extern int vs_nidps_nfc_init(void);
extern int vs_nidps_bluetooth_init(void);

char nidps_init()
{
    int ret = 0;
 
    ret = vs_nidps_eth_init(); 
    if (ret)
        return VS_ERR;

#if VS_NIDPS_BLUETOOTH_ENABLE
	vs_nidps_bluetooth_init();
#endif

#if VS_NIDPS_NFC_ENABLE
	vs_nidps_nfc_init();
#endif

    return VS_OK; 
}
