#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hidps.h"

extern int vs_audit_init();
extern int vs_stat_init();

char hidps_init()
{
    if (vs_audit_init())
        return VS_ERR;

	if (vs_stat_init())
		return VS_ERR;

    return VS_OK; 
}
