#ifndef _SOC_RULE_H_
#define _SOC_RULE_H_

#include <stdlib.h>
#include <stdio.h>
#include <string.h>


#include "suricata-common.h"
#include "suricata.h"
#include "conf.h"
#include "debug.h"
#include "detect-parse.h"
#include "detect.h"
#include "detect-engine.h"


int vs_nidps_rule(void);
char nidps_rule_finish(DetectEngineCtx *de_ctx, DetectEngineCtx *whitelist_de_ctx,
						int *good_sigs, int *bad_sigs, int *wl_good_sigs, int *wl_bad_sigs);
#endif
