#include <stdio.h>
#include <stdlib.h>

#include "vsbase.h"
#include "vs_libev.h"

static struct ev_loop *vs_event_loop;

int vs_libev_init(void)
{
#if 0
    int flags = EVFLAG_NOENV;

    flags |= EVBACKEND_SELECT;
#endif 
    //default loop never NULL, define in libev.
    vs_event_loop = ev_default_loop(0);

    return VS_OK;
}

int vs_libev_run(void)
{
    ev_loop(vs_event_loop, 0);    

    return VS_OK;
}

struct ev_loop* vs_libev_get_loop(void)
{
    return vs_event_loop;
}
