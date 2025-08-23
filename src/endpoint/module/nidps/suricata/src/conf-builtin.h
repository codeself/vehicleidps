#ifndef _CONF_BUILTIN_
#define _CONF_BUILTIN_

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>


enum {
	YAML_BUILTIN = 1,
	CLASS_BUILTIN,
	REF_BUILTIN,
	THRESH_BUILTIN,
};

//caller free return char * 
char *GetBuiltinConf(uint8_t type, uint32_t *len);

#endif
