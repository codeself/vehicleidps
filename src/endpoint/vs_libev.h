#ifndef _VS_LIBEV_H_
#define _VS_LIBEV_H_

#include <stdio.h>
#include <stdlib.h>

#include "ev.h"

int vs_libev_init(void);
int vs_libev_run(void);
struct ev_loop* vs_libev_get_loop(void);

#endif
