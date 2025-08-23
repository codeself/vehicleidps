#include "suricata-common.h"
#include "debug.h"
#include "decode.h"
#include "detect.h"
#include "util-debug.h"
#include "threads.h"
#include "detect-engine.h"
#include "app-layer-whitelist.h"
#include "detect-engine-sigorder.h"
#include "util-threshold-config.h"
#include "detect-parse.h"

static DetectEngineMasterCtx g_app_layer_whitelist_master_de_ctx = { SCMUTEX_INITIALIZER,
    0, 99, NULL, NULL, TENANT_SELECTOR_UNKNOWN, NULL, NULL, NULL, 1, 0};

static int WhitelistDetectEngineAddToList(DetectEngineCtx *instance)
{
    DetectEngineMasterCtx *master = &g_app_layer_whitelist_master_de_ctx;

    if (instance == NULL)
        return -1;

    if (master->list == NULL) {
        master->list = instance;
    } else {
        instance->next = master->list;
        master->list = instance;
    }

    return 0;
}

int WhitelistDetectEngineAddToMaster(DetectEngineCtx *de_ctx)
{
    int r;
    DetectEngineMasterCtx *master = &g_app_layer_whitelist_master_de_ctx;

    if (de_ctx == NULL)
        return -1;

    SCLogDebug("adding de_ctx %p to whitelist master", de_ctx);

    SCMutexLock(&master->lock);
    r = WhitelistDetectEngineAddToList(de_ctx);
    SCMutexUnlock(&master->lock);

	return r;
}

int WhitelistDetectEngineMoveToFreeList(DetectEngineCtx *de_ctx)
{
    DetectEngineMasterCtx *master = &g_app_layer_whitelist_master_de_ctx;

    SCMutexLock(&master->lock);
    DetectEngineCtx *instance = master->list;
    if (instance == NULL) {
        SCMutexUnlock(&master->lock);
        return -1;
    }

    /* remove from active list */
    if (instance == de_ctx) {
        master->list = instance->next;
    } else {
        DetectEngineCtx *prev = instance;
        instance = instance->next; /* already checked first element */

        while (instance) {
            DetectEngineCtx *next = instance->next;

            if (instance == de_ctx) {
                prev->next = instance->next;
                break;
            }

            prev = instance;
            instance = next;
        }
        if (instance == NULL) {
            SCMutexUnlock(&master->lock);
            return -1;
        }
    }

    /* instance is now detached from list */
    instance->next = NULL;

    /* add to free list */
    if (master->free_list == NULL) {
        master->free_list = instance;
    } else {
        instance->next = master->free_list;
        master->free_list = instance;
    }
    SCLogDebug("whitelist detect engine %p moved to free list (%u refs)", de_ctx, de_ctx->ref_cnt);

    SCMutexUnlock(&master->lock);
    return 0;
}

void WhitelistDetectEnginePruneFreeList(void)
{
    DetectEngineMasterCtx *master = &g_app_layer_whitelist_master_de_ctx;
    SCMutexLock(&master->lock);

    DetectEngineCtx *prev = NULL;
    DetectEngineCtx *instance = master->free_list;
    while (instance) {
        DetectEngineCtx *next = instance->next;

        SCLogDebug("whitelist detect engine %p has %u ref(s)", instance, instance->ref_cnt);

        if (instance->ref_cnt == 0) {
            if (prev == NULL) {
                master->free_list = next;
            } else {
                prev->next = next;
            }

            SCLogDebug("whitelist freeing detect engine %p", instance);
            DetectEngineCtxFree(instance);
            instance = NULL;
        }

        prev = instance;
        instance = next;
    }
    SCMutexUnlock(&master->lock);
}

void WhitelistDetectEngineBumpVersion(void)
{
    DetectEngineMasterCtx *master = &g_app_layer_whitelist_master_de_ctx;
    SCMutexLock(&master->lock);
    master->version++;
    SCLogDebug("whitelist master version now %u", master->version);
    SCMutexUnlock(&master->lock);
}

DetectEngineCtx *WhitelistDetectEngineGetCurrent(void)
{
    DetectEngineMasterCtx *master = &g_app_layer_whitelist_master_de_ctx;
    SCMutexLock(&master->lock);

    DetectEngineCtx *de_ctx = master->list;
    while (de_ctx) {
        if (de_ctx->type == DETECT_ENGINE_TYPE_NORMAL ||
            de_ctx->type == DETECT_ENGINE_TYPE_DD_STUB ||
            de_ctx->type == DETECT_ENGINE_TYPE_MT_STUB)
        {
            de_ctx->ref_cnt++;
            SCLogDebug("de_ctx %p ref_cnt %u", de_ctx, de_ctx->ref_cnt);
            SCMutexUnlock(&master->lock);
            return de_ctx;
        }
        de_ctx = de_ctx->next;
    }

    SCMutexUnlock(&master->lock);
    return NULL;
}

DetectEngineCtx *WhitelistDetectEngineGetByTenantId(int tenant_id)
{
    DetectEngineMasterCtx *master = &g_app_layer_whitelist_master_de_ctx;
    SCMutexLock(&master->lock);

    if (master->list == NULL) {
        SCMutexUnlock(&master->lock);
        return NULL;
    }

    DetectEngineCtx *de_ctx = master->list;
    while (de_ctx) {
        if (de_ctx->type == DETECT_ENGINE_TYPE_TENANT &&
                de_ctx->tenant_id == tenant_id)
        {
            de_ctx->ref_cnt++;
            break;
        }

        de_ctx = de_ctx->next;
    }

    SCMutexUnlock(&master->lock);
    return de_ctx;
}
