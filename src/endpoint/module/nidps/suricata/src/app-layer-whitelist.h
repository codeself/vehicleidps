#ifndef _APP_LAYER_WHITELIST_H_
#define _APP_LAYER_WHITELIST_H_
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "detect.h"
#include "app-layer-protos.h"

int WhitelistDetectEngineAddToMaster(DetectEngineCtx *);
int WhitelistDetectEngineMoveToFreeList(DetectEngineCtx *de_ctx);
void WhitelistDetectEnginePruneFreeList(void);
void WhitelistDetectEngineBumpVersion(void);
DetectEngineCtx *WhitelistDetectEngineGetCurrent(void);
DetectEngineCtx *WhitelistDetectEngineGetByTenantId(int tenant_id);


#endif
